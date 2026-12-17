package bump

import (
	"context"
	"crypto/sha1" //nolint:gosec // fake commit hashes for tests
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chainguard-dev/clog/slogtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"chainguard.dev/melange/pkg/renovate"
)

const expectedCommit = "0123456789abcdef0123456789abcdef01234567"

// fakeCommit is the commit fakeResolver gives a source.
func fakeCommit(source CheckoutSource) string {
	sum := sha1.Sum([]byte(source.Repository + "\x00" + source.Tag + "\x00" + source.Branch)) //nolint:gosec // not security relevant
	return hex.EncodeToString(sum[:])
}

// fakeResolver records the sources it is asked for and answers with
// fakeCommit.
type fakeResolver struct {
	calls []CheckoutSource
}

func (f *fakeResolver) resolve(_ context.Context, source CheckoutSource) (string, error) {
	f.calls = append(f.calls, source)
	return fakeCommit(source), nil
}

// copyTestdata copies a testdata file to a temporary directory and returns
// the copy's path.
func copyTestdata(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, data, 0o644))
	return path
}

func runBump(t *testing.T, path string, opts ...Option) error {
	t.Helper()
	ctx := slogtest.Context(t)
	rctx, err := renovate.New(renovate.WithConfig(path))
	require.NoError(t, err)
	return rctx.Renovate(ctx, New(ctx, opts...))
}

// pins returns the expected-commit of every git-checkout step in the file,
// as written, in document order: pipeline, finalize, then test.pipeline.
func pins(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc struct {
		Pipeline []yaml.Node `yaml:"pipeline"`
		Finalize []yaml.Node `yaml:"finalize"`
		Test     struct {
			Pipeline []yaml.Node `yaml:"pipeline"`
		} `yaml:"test"`
	}
	require.NoError(t, yaml.Unmarshal(data, &doc))

	var out []string
	var walk func(steps []yaml.Node)
	walk = func(steps []yaml.Node) {
		for _, step := range steps {
			var s struct {
				Uses     string            `yaml:"uses"`
				With     map[string]string `yaml:"with"`
				Pipeline []yaml.Node       `yaml:"pipeline"`
			}
			require.NoError(t, step.Decode(&s))
			if s.Uses == "git-checkout" {
				out = append(out, s.With["expected-commit"])
			}
			walk(s.Pipeline)
		}
	}
	walk(doc.Pipeline)
	walk(doc.Finalize)
	walk(doc.Test.Pipeline)
	return out
}

func source(repo, tag, branch string) CheckoutSource {
	return CheckoutSource{Repository: "https://example.com/cheese/" + repo, Tag: tag, Branch: branch}
}

func TestBump_commitResolver(t *testing.T) {
	path := copyTestdata(t, "resolve_checkouts.yaml")
	r := &fakeResolver{}
	require.NoError(t, runBump(t, path,
		WithTargetVersion("6.9"),
		WithExpectedCommit(expectedCommit),
		WithCommitResolver(r.resolve),
	))

	cng := fakeCommit(source("cng", "v6.9", ""))
	assert.Equal(t, []string{
		// pipeline
		expectedCommit, // first checkout
		cng,            // another repository on a version tag
		cng,            // the same source again
		expectedCommit, // the first checkout's source again
		fakeCommit(source("crisps", "constraints-6.9", "")), // same repository, another version tag
		fakeCommit(source("wine", "release-6-9", "")),       // var-transform tag, new value
		fakeCommit(source("board", "", "pmm-6.9")),          // version branch
		"corge",                  // fixed branch: kept
		"waldo",                  // no tag or branch: kept
		"grault",                 // fixed tag: skipped
		"${{vars.olive-commit}}", // templated: kept
		"",                       // no pin
		// finalize
		fakeCommit(source("chutney", "v6.9", "")),
		// test.pipeline
		cng,            // moves with the resolved cng checkout
		expectedCommit, // moves with the first checkout
		"corge",        // the kept bird checkout's source: stays
	}, pins(t, path))

	// Each other source is looked up once, with variables substituted for
	// the target version; kept, skipped, templated and unpinned checkouts
	// are not looked up.
	assert.ElementsMatch(t, []CheckoutSource{
		source("cng", "v6.9", ""),
		source("crisps", "constraints-6.9", ""),
		source("wine", "release-6-9", ""),
		source("board", "", "pmm-6.9"),
		source("chutney", "v6.9", ""),
	}, r.calls)
}

// Without a resolver, bump behaves as before: every checkout it updates gets
// the expected commit, whatever its source.
func TestBump_noCommitResolverUnchanged(t *testing.T) {
	path := copyTestdata(t, "resolve_checkouts.yaml")
	require.NoError(t, runBump(t, path,
		WithTargetVersion("6.9"),
		WithExpectedCommit(expectedCommit),
	))
	assert.Equal(t, []string{
		expectedCommit, expectedCommit, expectedCommit, expectedCommit,
		expectedCommit, expectedCommit, expectedCommit, expectedCommit,
		expectedCommit, // no tag or branch
		"grault", "${{vars.olive-commit}}", "",
		expectedCommit,
		expectedCommit, expectedCommit, expectedCommit,
	}, pins(t, path))
}

// Without an expected commit, bump updates no pins, and does not call the
// resolver.
func TestBump_commitResolverWithoutExpectedCommit(t *testing.T) {
	path := copyTestdata(t, "resolve_checkouts.yaml")
	before := pins(t, path)
	r := &fakeResolver{}
	require.NoError(t, runBump(t, path,
		WithTargetVersion("6.9"),
		WithCommitResolver(r.resolve),
	))
	assert.Equal(t, before, pins(t, path))
	assert.Empty(t, r.calls)
}

// A first checkout on a fixed tag keeps its pin, and a checkout of another
// source gets its own commit, not the first checkout's.
func TestBump_commitResolverFirstCheckoutFixed(t *testing.T) {
	path := copyTestdata(t, "resolve_first_checkout_fixed.yaml")
	r := &fakeResolver{}
	require.NoError(t, runBump(t, path,
		WithTargetVersion("25.6.1"),
		WithExpectedCommit(expectedCommit),
		WithCommitResolver(r.resolve),
	))
	graal := source("graal", "vm-25.6.1", "")
	assert.Equal(t, []string{"foo", fakeCommit(graal)}, pins(t, path))
	assert.Equal(t, []CheckoutSource{graal}, r.calls)
}

// With no top-level git-checkout step, bump cannot tell which source the
// expected commit belongs to, and behaves as it does without a resolver.
func TestBump_commitResolverNoTopLevelCheckout(t *testing.T) {
	path := copyTestdata(t, "resolve_nested_checkouts.yaml")
	r := &fakeResolver{}
	require.NoError(t, runBump(t, path,
		WithTargetVersion("6.9"),
		WithExpectedCommit(expectedCommit),
		WithCommitResolver(r.resolve),
	))
	assert.Equal(t, []string{expectedCommit, expectedCommit}, pins(t, path))
	assert.Empty(t, r.calls)
}

// A lone checkout always gets the expected commit; the resolver is not used.
func TestBump_commitResolverSingleCheckout(t *testing.T) {
	path := copyTestdata(t, "expected_commit.yaml")
	r := &fakeResolver{}
	require.NoError(t, runBump(t, path,
		WithTargetVersion("7.0.1"),
		WithExpectedCommit(expectedCommit),
		WithCommitResolver(r.resolve),
	))
	assert.Equal(t, []string{expectedCommit}, pins(t, path))
	assert.Empty(t, r.calls)
}

// A resolver that fails, or answers with something that is not a full commit
// hash, fails the bump, and the file is left as it was.
func TestBump_commitResolverFailsClosed(t *testing.T) {
	for _, tt := range []struct {
		name   string
		answer string
		err    error
		want   string
	}{
		{name: "error", err: errors.New("tag not found"), want: "tag not found"},
		{name: "empty", answer: "", want: "is not a full commit hash"},
		{name: "short", answer: "0123456", want: "is not a full commit hash"},
		{name: "tag name", answer: "v6.9", want: "is not a full commit hash"},
		{name: "upper case", answer: strings.ToUpper(expectedCommit), want: "is not a full commit hash"},
		{name: "trailing newline", answer: expectedCommit + "\n", want: "is not a full commit hash"},
		{name: "41 characters", answer: expectedCommit + "0", want: "is not a full commit hash"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := copyTestdata(t, "resolve_checkouts.yaml")
			before, err := os.ReadFile(path)
			require.NoError(t, err)

			err = runBump(t, path,
				WithTargetVersion("6.9"),
				WithExpectedCommit(expectedCommit),
				WithCommitResolver(func(context.Context, CheckoutSource) (string, error) {
					return tt.answer, tt.err
				}),
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)

			after, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, string(before), string(after))
		})
	}
}

// A SHA-256 object name is a full commit hash.
func TestBump_commitResolverSHA256(t *testing.T) {
	sha256Commit := strings.Repeat("ab", 32)
	path := copyTestdata(t, "resolve_first_checkout_fixed.yaml")
	require.NoError(t, runBump(t, path,
		WithTargetVersion("25.6.1"),
		WithExpectedCommit(expectedCommit),
		WithCommitResolver(func(context.Context, CheckoutSource) (string, error) {
			return sha256Commit, nil
		}),
	))
	assert.Equal(t, []string{"foo", sha256Commit}, pins(t, path))
}

// A checkout whose source bump cannot evaluate gets the expected commit, as
// without a resolver; other checkouts are still resolved.
func TestBump_commitResolverUnevaluableCheckout(t *testing.T) {
	path := copyTestdata(t, "resolve_unevaluable.yaml")
	r := &fakeResolver{}
	require.NoError(t, runBump(t, path,
		WithTargetVersion("6.9"),
		WithExpectedCommit(expectedCommit),
		WithCommitResolver(r.resolve),
	))
	wine := source("wine", "v6.9", "")
	assert.Equal(t, []string{expectedCommit, expectedCommit, fakeCommit(wine)}, pins(t, path))
	assert.Equal(t, []CheckoutSource{wine}, r.calls)
}

// When bump cannot evaluate the first checkout's source, it behaves as it
// does without a resolver.
func TestBump_commitResolverUnevaluableFirstCheckout(t *testing.T) {
	path := copyTestdata(t, "resolve_unevaluable_first.yaml")
	r := &fakeResolver{}
	require.NoError(t, runBump(t, path,
		WithTargetVersion("6.9"),
		WithExpectedCommit(expectedCommit),
		WithCommitResolver(r.resolve),
	))
	assert.Equal(t, []string{expectedCommit, expectedCommit}, pins(t, path))
	assert.Empty(t, r.calls)
}

// When the version does not change (an epoch bump), other sources are still
// resolved, at the current version.
func TestBump_commitResolverSameVersion(t *testing.T) {
	path := copyTestdata(t, "resolve_first_checkout_fixed.yaml")
	r := &fakeResolver{}
	require.NoError(t, runBump(t, path,
		WithTargetVersion("6.8"),
		WithExpectedCommit(expectedCommit),
		WithCommitResolver(r.resolve),
	))
	graal := source("graal", "vm-6.8", "")
	assert.Equal(t, []string{"foo", fakeCommit(graal)}, pins(t, path))
	assert.Equal(t, []CheckoutSource{graal}, r.calls)
}
