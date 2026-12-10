package build

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"chainguard.dev/melange/pkg/config"
	"chainguard.dev/melange/pkg/container"
)

type stepRunner struct {
	tarRunner
	fail string
}

func (r *stepRunner) Run(_ context.Context, _ *container.Config, _ map[string]string, cmd ...string) error {
	if r.fail != "" && strings.Contains(strings.Join(cmd, " "), r.fail) {
		return errors.New("step failed")
	}
	return nil
}

func runSteps(t *testing.T, pr *pipelineRunner, steps []config.Pipeline) (trace.Span, error) {
	t.Helper()
	ctx, root := otel.Tracer("melange").Start(t.Context(), "root")
	err := pr.runPipelines(ctx, steps)
	root.End()
	return root, err
}

func stepAttr(s sdktrace.ReadOnlySpan, key string) string {
	for _, a := range s.Attributes() {
		if a.Key == attribute.Key(key) {
			return a.Value.AsString()
		}
	}
	return ""
}

func stepsByUses(spans []sdktrace.ReadOnlySpan) map[string]sdktrace.ReadOnlySpan {
	m := map[string]sdktrace.ReadOnlySpan{}
	for _, s := range spans {
		m[stepAttr(s, "melange.step.uses")] = s
	}
	return m
}

const falseIf = "'a' == 'b'"

func TestPipelineStepSpansOff(t *testing.T) {
	rec := recordSpans(t)
	pr := &pipelineRunner{config: &container.Config{}, runner: &stepRunner{}}
	root, err := runSteps(t, pr, []config.Pipeline{{Uses: "fetch", Pipeline: []config.Pipeline{{Runs: "true"}}}, {Runs: "true"}})
	require.NoError(t, err)
	require.Empty(t, spansNamed(rec, root.SpanContext().TraceID(), "pipelineStep"))
}

func TestPipelineStepSpansNesting(t *testing.T) {
	rec := recordSpans(t)
	pr := &pipelineRunner{config: &container.Config{}, runner: &stepRunner{}, traceSteps: true}
	root, err := runSteps(t, pr, []config.Pipeline{
		{Uses: "fetch", Pipeline: []config.Pipeline{{Runs: "echo a1"}, {Runs: "echo a2", If: falseIf}}},
		{Runs: "echo b", If: falseIf},
		{Uses: "autoconf/make"},
	})
	require.NoError(t, err)
	spans := spansNamed(rec, root.SpanContext().TraceID(), "pipelineStep")
	require.Len(t, spans, 3)
	by := stepsByUses(spans)
	rootID := root.SpanContext().SpanID()
	require.Equal(t, rootID, by["fetch"].Parent().SpanID())
	require.Equal(t, rootID, by["autoconf/make"].Parent().SpanID())
	require.Equal(t, by["fetch"].SpanContext().SpanID(), by["runs"].Parent().SpanID())
	for _, s := range spans {
		require.Equal(t, codes.Unset, s.Status().Code)
	}
}

func TestPipelineStepSpanUses(t *testing.T) {
	rec := recordSpans(t)
	pr := &pipelineRunner{config: &container.Config{}, runner: &stepRunner{}, traceSteps: true}
	root, err := runSteps(t, pr, []config.Pipeline{
		{Uses: "git-checkout", Name: "checkout"},
		{Runs: "true", Name: "build it"},
		{Runs: "true"},
	})
	require.NoError(t, err)
	spans := spansNamed(rec, root.SpanContext().TraceID(), "pipelineStep")
	got := make([]string, 0, len(spans))
	for _, s := range spans {
		got = append(got, stepAttr(s, "melange.step.uses"))
	}
	require.Equal(t, []string{"git-checkout", "runs", "runs"}, got)
}

func TestPipelineStepConfigSHA256(t *testing.T) {
	hashes := func(strict []string, steps []config.Pipeline) map[string]string {
		rec := recordSpans(t)
		pr := &pipelineRunner{config: &container.Config{}, runner: &stepRunner{}, traceSteps: true, strictSources: strict}
		root, err := runSteps(t, pr, steps)
		require.NoError(t, err)
		out := map[string]string{}
		for u, s := range stepsByUses(spansNamed(rec, root.SpanContext().TraceID(), "pipelineStep")) {
			out[u] = stepAttr(s, "melange.step.config_sha256")
		}
		return out
	}
	fetch := func(uri string) []config.Pipeline {
		return []config.Pipeline{{Uses: "fetch", With: map[string]string{"uri": uri}}}
	}
	h := hashes(nil, fetch("a"))
	require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), h["fetch"])
	require.Equal(t, h["fetch"], hashes(nil, fetch("a"))["fetch"])
	require.NotEqual(t, h["fetch"], hashes(nil, fetch("b"))["fetch"])

	kid := func(x string) config.Pipeline { return config.Pipeline{Uses: "child", With: map[string]string{"x": x}} }
	parent := func(env map[string]string, x string) []config.Pipeline {
		return []config.Pipeline{{Uses: "git-checkout", Environment: env, Pipeline: []config.Pipeline{kid(x)}}}
	}
	require.NotEqual(t, hashes(nil, parent(nil, "1"))["git-checkout"], hashes(nil, parent(nil, "2"))["git-checkout"])

	alone := hashes(nil, []config.Pipeline{kid("1")})["child"]
	withEnv := hashes(nil, parent(map[string]string{"FOO": "bar"}, "1"))["child"]
	noEnv := hashes(nil, parent(nil, "1"))["child"]
	strict := hashes([]string{"git-checkout"}, parent(nil, "1"))["child"]
	require.Equal(t, alone, withEnv)
	require.Equal(t, alone, noEnv)
	require.Equal(t, alone, strict)
}

func TestPipelineStepSpanErrors(t *testing.T) {
	tests := []struct {
		name    string
		steps   []config.Pipeline
		fail    string
		wantErr []string
	}{
		{"command", []config.Pipeline{{Uses: "fail-me", Runs: "exit-marker"}}, "exit-marker", []string{"fail-me"}},
		{"child", []config.Pipeline{{Uses: "parent", Pipeline: []config.Pipeline{{Uses: "kid", Runs: "exit-marker"}}}}, "exit-marker", []string{"parent", "kid"}},
		{"assertion", []config.Pipeline{{
			Uses:       "parent",
			Assertions: &config.PipelineAssertions{RequiredSteps: 2},
			Pipeline:   []config.Pipeline{{Uses: "kid"}, {Uses: "skipped", If: falseIf}},
		}}, "", []string{"parent"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := recordSpans(t)
			pr := &pipelineRunner{config: &container.Config{}, runner: &stepRunner{fail: tc.fail}, traceSteps: true}
			root, err := runSteps(t, pr, tc.steps)
			require.Error(t, err)
			by := stepsByUses(spansNamed(rec, root.SpanContext().TraceID(), "pipelineStep"))
			for _, u := range tc.wantErr {
				require.Equal(t, codes.Error, by[u].Status().Code, u)
				require.NotEmpty(t, by[u].Status().Description, u)
			}
			if tc.name == "assertion" {
				require.Equal(t, codes.Unset, by["kid"].Status().Code)
			}
		})
	}
}

func TestTracePipelineStepsOption(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(fmt.Sprint(on), func(t *testing.T) {
			b := &Build{}
			if on {
				require.NoError(t, WithTracePipelineSteps(true)(b))
			}
			require.Equal(t, on, b.newPipelineRunner(&container.Config{}).traceSteps)
			tst := &Test{}
			if on {
				require.NoError(t, WithTestTracePipelineSteps(true)(tst))
			}
			require.Equal(t, on, tst.newPipelineRunner(&container.Config{}).traceSteps)
		})
	}
	b := &Build{}
	require.NoError(t, WithTracePipelineSteps(false)(b))
	require.False(t, b.newPipelineRunner(&container.Config{}).traceSteps)
}
