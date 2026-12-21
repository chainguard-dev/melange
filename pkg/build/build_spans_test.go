package build

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	apkofs "chainguard.dev/apko/pkg/apk/fs"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"chainguard.dev/melange/pkg/build/sbom"
	"chainguard.dev/melange/pkg/config"
)

// recordSpans installs a global recording tracer provider, so callers must
// not run in parallel.
func recordSpans(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	})
	return rec
}

func spansNamed(rec *tracetest.SpanRecorder, tid trace.TraceID, name string) []sdktrace.ReadOnlySpan {
	var out []sdktrace.ReadOnlySpan
	for _, s := range rec.Ended() {
		if s.SpanContext().TraceID() == tid && s.Name() == name {
			out = append(out, s)
		}
	}
	return out
}

type fakeSBOMGenerator struct{ err error }

func (f *fakeSBOMGenerator) GenerateSBOM(context.Context, *sbom.GeneratorContext) error {
	return f.err
}

func postBuildChecksFixture(t *testing.T) (*Build, []linterTarget) {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	for _, n := range []string{"foo", "foo-a", "foo-b"} {
		if err := os.MkdirAll(filepath.Join(dir, "melange-out", n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b := &Build{
		Configuration: &config.Configuration{
			Package:     config.Package{Name: "foo", Version: "1.0.0"},
			Subpackages: []config.Subpackage{{Name: "foo-a"}, {Name: "foo-b"}},
		},
		WorkspaceDir:               dir,
		WorkspaceDirFS:             apkofs.DirFS(ctx, dir),
		ConfigFile:                 "foo.yaml",
		ConfigFileRepositoryURL:    "https://github.com/wolfi-dev/os",
		ConfigFileRepositoryCommit: "c0ffee",
		SBOMGenerator:              &fakeSBOMGenerator{},
	}
	return b, []linterTarget{{pkgName: "foo"}, {pkgName: "foo-a"}, {pkgName: "foo-b"}}
}

func TestPostBuildCheckSpans(t *testing.T) {
	rec := recordSpans(t)
	b, queue := postBuildChecksFixture(t)
	ctx, parent := otel.Tracer("melange").Start(t.Context(), "BuildPackage")
	err := b.postBuildChecks(ctx, queue, "wolfi")
	parent.End()
	if err != nil {
		t.Fatalf("postBuildChecks: %v", err)
	}
	for _, name := range []string{"lintBuild", "licenseCheck", "generateSBOM"} {
		got := spansNamed(rec, parent.SpanContext().TraceID(), name)
		if len(got) != 1 {
			t.Fatalf("%s: got %d spans, want 1", name, len(got))
		}
		s := got[0]
		if s.Parent().SpanID() != parent.SpanContext().SpanID() {
			t.Errorf("%s: parent is not BuildPackage", name)
		}
		if n := len(s.Attributes()); n != 0 {
			t.Errorf("%s: %d attributes, want 0", name, n)
		}
		if s.Status().Code != codes.Unset {
			t.Errorf("%s: status %v, want Unset", name, s.Status().Code)
		}
	}
}

func TestPostBuildCheckSpansOnFailure(t *testing.T) {
	tests := []struct {
		name, failing  string
		later, earlier []string
		mutate         func(*Build)
	}{
		{"lint", "lintBuild", []string{"licenseCheck", "generateSBOM"}, nil, func(b *Build) { b.LintRequire = []string{"no-such-linter"} }},
		{"license", "licenseCheck", []string{"generateSBOM"}, []string{"lintBuild"}, func(b *Build) {
			b.Configuration.Package.Copyright = []config.Copyright{{License: "MIT", LicensePath: "does-not-exist"}}
		}},
		{"sbom", "generateSBOM", nil, []string{"lintBuild", "licenseCheck"}, func(b *Build) {
			b.SBOMGenerator = &fakeSBOMGenerator{err: errors.New("sbom boom")}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := recordSpans(t)
			b, queue := postBuildChecksFixture(t)
			tt.mutate(b)
			ctx, parent := otel.Tracer("melange").Start(t.Context(), "BuildPackage")
			err := b.postBuildChecks(ctx, queue, "wolfi")
			parent.End()
			if err == nil {
				t.Fatal("postBuildChecks: want error")
			}
			tid := parent.SpanContext().TraceID()
			got := spansNamed(rec, tid, tt.failing)
			if len(got) != 1 {
				t.Fatalf("%s: got %d spans, want 1", tt.failing, len(got))
			}
			if st := got[0].Status(); st.Code != codes.Error || st.Description != err.Error() {
				t.Errorf("%s: status %+v, want Error %q", tt.failing, st, err.Error())
			}
			for _, n := range tt.later {
				if s := spansNamed(rec, tid, n); len(s) != 0 {
					t.Errorf("%s recorded after %s failed", n, tt.failing)
				}
			}
			for _, n := range tt.earlier {
				s := spansNamed(rec, tid, n)
				if len(s) != 1 || s[0].Status().Code != codes.Unset {
					t.Errorf("%s: want one Unset span", n)
				}
			}
		})
	}
}
