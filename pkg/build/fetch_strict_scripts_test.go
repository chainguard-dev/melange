// Copyright 2026 Chainguard, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package build

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// These tests run the real fetch script under busybox sh, with a wget on PATH
// that only records its arguments, and check when --strict-sources-from-cache
// lets the step reach it.

const fetchStrictRefusal = "--strict-sources-from-cache: refusing to fetch"

// fetchStrictURI carries userinfo, a query and a fragment; fetchStrictBareURI
// is what may be printed of it.
const (
	fetchStrictURI     = "https://u:" + credentialsTestSecret + "@example.com/foo-1.tar.gz?token=" + credentialsTestSecret + "#frag"
	fetchStrictBareURI = "https://example.com/foo-1.tar.gz"
)

// fetchSaveStub is a wget stub body that saves "artifact\n" under the basename
// of the URI it is given, which is the name the script looks for.
const fetchSaveStub = "for a; do last=$a; done\nprintf 'artifact\\n' > \"$(basename \"$last\")\"\nexit 0"

var fetchStrictEnv = map[string]string{"MELANGE_SOURCE_RESTORE": "1", "MELANGE_SOURCE_STRICT": "1"}

// fetchStrictRun runs the fetch script with the given inputs in work, against
// cache. It returns the output, the arguments wget was called with, nil when
// it was not called, and the error.
func fetchStrictRun(t *testing.T, work, cache string, with, environ map[string]string) (string, []string, error) {
	t.Helper()
	return fetchStrictRunStub(t, "exit 1", work, cache, with, environ)
}

// fetchStrictRunStub is fetchStrictRun with a wget that runs body after it
// records its arguments.
func fetchStrictRunStub(t *testing.T, body, work, cache string, with, environ map[string]string) (string, []string, error) {
	t.Helper()
	return fetchRunStubOnPath(t, body, os.Getenv("PATH"), work, cache, with, environ)
}

// fetchRunStubOnPath is fetchStrictRunStub with the script's PATH set to the
// wget stub followed by path.
func fetchRunStubOnPath(t *testing.T, body, path, work, cache string, with, environ map[string]string) (string, []string, error) {
	t.Helper()
	_, err := exec.LookPath("busybox")
	credentialsRequire(t, err, "busybox")

	bin := t.TempDir()
	log := filepath.Join(bin, "wget.log")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '" + log + "'\n" + body + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(bin, "wget"), []byte(stub), 0o755))

	cmd := credentialsCommand(t, "fetch", cache, with, environ)
	cmd.Dir = work
	cmd.Env = append(cmd.Env, "PATH="+bin+string(os.PathListSeparator)+path)
	out, runErr := cmd.CombinedOutput()

	var args []string
	if b, err := os.ReadFile(log); err == nil {
		args = strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	} else {
		require.ErrorIs(t, err, os.ErrNotExist)
	}
	return string(out), args, runErr
}

func fetchStrictSums(body []byte) (string, string) {
	s256, s512 := sha256.Sum256(body), sha512.Sum512(body)
	return hex.EncodeToString(s256[:]), hex.EncodeToString(s512[:])
}

// A strict fetch that finds the artifact nowhere fails before wget, and says
// what it needed without printing the credentials the URI carries.
func TestFetchStrictRefusesMiss(t *testing.T) {
	t.Parallel()
	s256, s512 := fetchStrictSums([]byte("artifact\n"))
	for _, tt := range []struct {
		name string
		with map[string]string
		key  string
	}{
		{name: "expected-sha256", with: map[string]string{"expected-sha256": s256}, key: "sha256:" + s256},
		{name: "expected-sha512", with: map[string]string{"expected-sha512": s512}, key: "sha512:" + s512},
		{name: "expected-none", with: map[string]string{"expected-none": "true"}, key: ".uri"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			with := map[string]string{"uri": fetchStrictURI, "extract": "false"}
			maps.Copy(with, tt.with)
			out, wget, err := fetchStrictRun(t, t.TempDir(), t.TempDir(), with, fetchStrictEnv)
			require.Error(t, err, out)
			require.Nil(t, wget, "wget must not be called\n%s", out)
			require.True(t, strings.HasPrefix(out, fetchStrictRefusal), "output must start with the refusal:\n%s", out)
			require.Contains(t, out, fetchStrictBareURI)
			require.Contains(t, out, tt.key)
			require.NotContains(t, out, "no a ")
			for _, leak := range []string{credentialsTestSecret, "u:", "@example.com", "?token", "#frag"} {
				require.NotContains(t, out, leak)
			}
		})
	}
}

// A strict fetch takes the artifact from the cache, or from the workspace, and
// never calls wget for it.
func TestFetchStrictUsesCacheAndWorkspace(t *testing.T) {
	t.Parallel()
	body := []byte("artifact\n")
	s256, s512 := fetchStrictSums(body)
	for _, tt := range []struct {
		name      string
		with      map[string]string
		cache     map[string]string
		workspace bool
		found     string
	}{
		{
			name:  "sha256 key in the cache",
			with:  map[string]string{"expected-sha256": s256},
			cache: map[string]string{"sha256:" + s256: string(body)},
			found: "sha256:" + s256 + " in cache",
		},
		{
			name:  "sha512 key in the cache",
			with:  map[string]string{"expected-sha512": s512},
			cache: map[string]string{"sha512:" + s512: string(body)},
			found: "sha512:" + s512 + " in cache",
		},
		{
			name: "expected-none by its URL record",
			with: map[string]string{"expected-none": "true"},
			cache: map[string]string{
				"sha256:" + s256:          string(body),
				"sha256:" + s256 + ".uri": fetchStrictBareURI + "\n",
			},
			found: "sha256:" + s256 + " in cache, by its URL",
		},
		{
			name:      "workspace file that passes its checksum",
			with:      map[string]string{"expected-sha256": s256},
			workspace: true,
			found:     "Expected sha256: " + s256,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cache, work := t.TempDir(), t.TempDir()
			for name, content := range tt.cache {
				require.NoError(t, os.WriteFile(filepath.Join(cache, name), []byte(content), 0o644))
			}
			if tt.workspace {
				require.NoError(t, os.WriteFile(filepath.Join(work, "foo-1.tar.gz"), body, 0o644))
			}
			with := map[string]string{"uri": fetchStrictBareURI, "extract": "false"}
			maps.Copy(with, tt.with)
			out, wget, err := fetchStrictRun(t, work, cache, with, fetchStrictEnv)
			require.NoError(t, err, out)
			require.Nil(t, wget, "wget must not be called\n%s", out)
			require.Contains(t, out, tt.found)
			require.NotContains(t, out, fetchStrictRefusal)
			got, err := os.ReadFile(filepath.Join(work, "foo-1.tar.gz"))
			require.NoError(t, err)
			require.Equal(t, body, got)
		})
	}
}

// A strict fetch fails on the checksum when the cached bytes do not match
// their key, and does not fall back to wget.
func TestFetchStrictCachedChecksumMismatch(t *testing.T) {
	t.Parallel()
	s256, _ := fetchStrictSums([]byte("artifact\n"))
	cache := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cache, "sha256:"+s256), []byte("swapped\n"), 0o644))
	out, wget, err := fetchStrictRun(t, t.TempDir(), cache, map[string]string{
		"uri": fetchStrictBareURI, "expected-sha256": s256, "extract": "false",
	}, fetchStrictEnv)
	require.Error(t, err, out)
	require.Nil(t, wget, "wget must not be called\n%s", out)
	require.Contains(t, out, "fetch: Expected sha256 does not match found")
	require.NotContains(t, out, fetchStrictRefusal)
}

// Without MELANGE_SOURCE_STRICT a cache miss reaches wget, with or without
// MELANGE_SOURCE_RESTORE.
func TestFetchNotStrictCallsWget(t *testing.T) {
	t.Parallel()
	s256, _ := fetchStrictSums([]byte("artifact\n"))
	for _, tt := range []struct {
		name    string
		environ map[string]string
	}{
		{name: "no source env"},
		{name: "restore only", environ: map[string]string{"MELANGE_SOURCE_RESTORE": "1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, wget, err := fetchStrictRun(t, t.TempDir(), t.TempDir(), map[string]string{
				"uri": fetchStrictURI, "expected-sha256": s256, "extract": "false",
			}, tt.environ)
			require.Error(t, err, "the wget stub fails\n%s", out)
			require.Contains(t, wget, fetchStrictURI, out)
			require.NotContains(t, out, fetchStrictRefusal)
		})
	}
}

// A strict fetch refuses a step that sets expected-none together with a
// checksum before it looks in the cache, whether or not the cached bytes match
// that checksum.
func TestFetchStrictRefusesExpectedNoneWithChecksum(t *testing.T) {
	t.Parallel()
	body := []byte("artifact\n")
	s256, s512 := fetchStrictSums(body)
	for _, tt := range []struct {
		name, input, key, cached string
	}{
		{name: "sha256, matching cache", input: "expected-sha256", key: "sha256:" + s256, cached: string(body)},
		{name: "sha256, swapped cache", input: "expected-sha256", key: "sha256:" + s256, cached: "swapped\n"},
		{name: "sha512, matching cache", input: "expected-sha512", key: "sha512:" + s512, cached: string(body)},
		{name: "sha512, swapped cache", input: "expected-sha512", key: "sha512:" + s512, cached: "swapped\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cache, work := t.TempDir(), t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(cache, tt.key), []byte(tt.cached), 0o644))
			_, sum, _ := strings.Cut(tt.key, ":")
			out, wget, err := fetchStrictRun(t, work, cache, map[string]string{
				"uri": fetchStrictBareURI, "extract": "false", "expected-none": "true", tt.input: sum,
			}, fetchStrictEnv)
			require.Error(t, err, out)
			require.Nil(t, wget, "wget must not be called\n%s", out)
			require.True(t, strings.HasPrefix(out, "--strict-sources-from-cache:"), "output must start with the refusal:\n%s", out)
			require.Contains(t, out, "expected-none")
			require.Contains(t, out, tt.input)
			require.NotContains(t, out, "in cache")
			_, err = os.Lstat(filepath.Join(work, "foo-1.tar.gz"))
			require.ErrorIs(t, err, os.ErrNotExist, "the cached artifact must not be copied\n%s", out)
		})
	}
}

// Without MELANGE_SOURCE_STRICT, expected-none together with a checksum takes
// whatever the cache holds under that checksum and skips validation.
func TestFetchNotStrictExpectedNoneWithChecksum(t *testing.T) {
	t.Parallel()
	s256, s512 := fetchStrictSums([]byte("artifact\n"))
	swapped := []byte("swapped\n")
	for _, tt := range []struct {
		name, input, key string
		environ          map[string]string
	}{
		{name: "sha256, no source env", input: "expected-sha256", key: "sha256:" + s256},
		{name: "sha256, restore only", input: "expected-sha256", key: "sha256:" + s256, environ: map[string]string{"MELANGE_SOURCE_RESTORE": "1"}},
		{name: "sha512, no source env", input: "expected-sha512", key: "sha512:" + s512},
		{name: "sha512, restore only", input: "expected-sha512", key: "sha512:" + s512, environ: map[string]string{"MELANGE_SOURCE_RESTORE": "1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cache, work := t.TempDir(), t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(cache, tt.key), swapped, 0o644))
			_, sum, _ := strings.Cut(tt.key, ":")
			out, wget, err := fetchStrictRun(t, work, cache, map[string]string{
				"uri": fetchStrictBareURI, "extract": "false", "expected-none": "true", tt.input: sum,
			}, tt.environ)
			require.NoError(t, err, out)
			require.Nil(t, wget, "wget must not be called\n%s", out)
			require.Contains(t, out, tt.key+" in cache")
			require.Contains(t, out, "fetch: Checksum validation skipped")
			require.NotContains(t, out, "--strict-sources-from-cache:")
			got, err := os.ReadFile(filepath.Join(work, "foo-1.tar.gz"))
			require.NoError(t, err)
			require.Equal(t, swapped, got)
		})
	}
}

// A strict expected-none fetch whose URL record matches, but whose artifact
// does not hash to its name, fails without wget and says so, rather than
// claiming the cache has no record.
func TestFetchStrictExpectedNoneRecordMismatch(t *testing.T) {
	t.Parallel()
	s256, _ := fetchStrictSums([]byte("artifact\n"))
	cache, work := t.TempDir(), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cache, "sha256:"+s256), []byte("swapped\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cache, "sha256:"+s256+".uri"), []byte(fetchStrictBareURI+"\n"), 0o644))
	out, wget, err := fetchStrictRun(t, work, cache, map[string]string{
		"uri": fetchStrictBareURI, "expected-none": "true", "extract": "false",
	}, fetchStrictEnv)
	require.Error(t, err, out)
	require.Nil(t, wget, "wget must not be called\n%s", out)
	require.Contains(t, out, fetchStrictRefusal)
	require.Contains(t, out, fetchStrictBareURI)
	require.Contains(t, out, "sha256:"+s256)
	require.Contains(t, out, "does not match its name")
	require.NotContains(t, out, "has no")
	_, err = os.Lstat(filepath.Join(work, "foo-1.tar.gz"))
	require.ErrorIs(t, err, os.ErrNotExist, "the mismatched artifact must not be copied\n%s", out)
}

// A strict expected-none fetch takes no artifact whose URL record names
// another URL: it refuses as on a miss. With only MELANGE_SOURCE_RESTORE the
// same cache leads to wget.
func TestFetchStrictExpectedNoneOtherURL(t *testing.T) {
	t.Parallel()
	body := []byte("artifact\n")
	s256, _ := fetchStrictSums(body)
	cache := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cache, "sha256:"+s256), body, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cache, "sha256:"+s256+".uri"), []byte("https://example.com/bar-2.tar.gz\n"), 0o644))
	with := map[string]string{"uri": fetchStrictBareURI, "expected-none": "true", "extract": "false"}

	work := t.TempDir()
	out, wget, err := fetchStrictRun(t, work, cache, with, fetchStrictEnv)
	require.Error(t, err, out)
	require.Nil(t, wget, "wget must not be called\n%s", out)
	require.True(t, strings.HasPrefix(out, fetchStrictRefusal), "output must start with the refusal:\n%s", out)
	require.Contains(t, out, "the cache has no sha256:*.uri record")
	require.NotContains(t, out, "in cache")
	_, err = os.Lstat(filepath.Join(work, "foo-1.tar.gz"))
	require.ErrorIs(t, err, os.ErrNotExist, "the other URL's artifact must not be copied\n%s", out)

	out, wget, err = fetchStrictRun(t, t.TempDir(), cache, with, map[string]string{"MELANGE_SOURCE_RESTORE": "1"})
	require.Error(t, err, "the wget stub fails\n%s", out)
	require.Contains(t, wget, fetchStrictBareURI, out)
	require.NotContains(t, out, "in cache")
}

// What a non-strict expected-none fetch stashes from a URI with credentials, a
// strict fetch of the same URI finds again by its URL.
func TestFetchStrictExpectedNoneFindsStash(t *testing.T) {
	t.Parallel()
	body := []byte("artifact\n")
	s256, _ := fetchStrictSums(body)
	stash := t.TempDir()
	with := map[string]string{"uri": fetchStrictURI, "expected-none": "true", "extract": "false"}

	out, wget, err := fetchStrictRunStub(t, fetchSaveStub, t.TempDir(), t.TempDir(), with, map[string]string{"MELANGE_SOURCE_STASH": stash})
	require.NoError(t, err, out)
	require.Contains(t, wget, fetchStrictURI, out)
	got, err := os.ReadFile(filepath.Join(stash, "sha256:"+s256))
	require.NoError(t, err, out)
	require.Equal(t, body, got)
	got, err = os.ReadFile(filepath.Join(stash, "sha256:"+s256+".uri"))
	require.NoError(t, err, out)
	require.Equal(t, fetchStrictBareURI+"\n", string(got))

	work := t.TempDir()
	out, wget, err = fetchStrictRun(t, work, stash, with, fetchStrictEnv)
	require.NoError(t, err, out)
	require.Nil(t, wget, "wget must not be called\n%s", out)
	require.Contains(t, out, "sha256:"+s256+" in cache, by its URL")
	got, err = os.ReadFile(filepath.Join(work, filepath.Base(fetchStrictURI)))
	require.NoError(t, err, out)
	require.Equal(t, body, got)
}

// A strict expected-none fetch passes over a matching URL record whose bytes
// do not hash to its name and takes a later valid one.
func TestFetchStrictExpectedNoneSkipsBadRecord(t *testing.T) {
	t.Parallel()
	body := []byte("artifact\n")
	s256, _ := fetchStrictSums(body)
	// all zeros sorts before any other sha256, so the bad record is tried first
	bad := "sha256:" + strings.Repeat("0", 64)
	cache, work := t.TempDir(), t.TempDir()
	for name, content := range map[string]string{
		bad:                       "swapped\n",
		bad + ".uri":              fetchStrictBareURI + "\n",
		"sha256:" + s256:          string(body),
		"sha256:" + s256 + ".uri": fetchStrictBareURI + "\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(cache, name), []byte(content), 0o644))
	}
	out, wget, err := fetchStrictRun(t, work, cache, map[string]string{
		"uri": fetchStrictBareURI, "expected-none": "true", "extract": "false",
	}, fetchStrictEnv)
	require.NoError(t, err, out)
	require.Nil(t, wget, "wget must not be called\n%s", out)
	require.Contains(t, out, "sha256:"+s256+" in cache, by its URL")
	require.NotContains(t, out, fetchStrictRefusal)
	got, err := os.ReadFile(filepath.Join(work, "foo-1.tar.gz"))
	require.NoError(t, err)
	require.Equal(t, body, got)
}

// A strict expected-none fetch whose URL record matches, but whose artifact
// is not in the cache, fails without wget and names the missing artifact.
func TestFetchStrictExpectedNoneRecordArtifactMissing(t *testing.T) {
	t.Parallel()
	s256, _ := fetchStrictSums([]byte("artifact\n"))
	cache, work := t.TempDir(), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cache, "sha256:"+s256+".uri"), []byte(fetchStrictBareURI+"\n"), 0o644))
	out, wget, err := fetchStrictRun(t, work, cache, map[string]string{
		"uri": fetchStrictBareURI, "expected-none": "true", "extract": "false",
	}, fetchStrictEnv)
	require.Error(t, err, out)
	require.Nil(t, wget, "wget must not be called\n%s", out)
	require.True(t, strings.HasPrefix(out, fetchStrictRefusal), "output must start with the refusal:\n%s", out)
	require.Contains(t, out, fetchStrictBareURI)
	require.Contains(t, out, "the recorded artifact sha256:"+s256+" is missing")
	require.NotContains(t, out, "has no")
}

// A strict expected-none fetch with no URL record in the cache accepts a file
// of the URL's basename already in the workspace, as docs/BUILD-CACHE.md
// documents.
func TestFetchStrictExpectedNoneWorkspaceFile(t *testing.T) {
	t.Parallel()
	body := []byte("artifact\n")
	work := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(work, "foo-1.tar.gz"), body, 0o644))
	out, wget, err := fetchStrictRun(t, work, t.TempDir(), map[string]string{
		"uri": fetchStrictBareURI, "expected-none": "true", "extract": "false",
	}, fetchStrictEnv)
	require.NoError(t, err, out)
	require.Nil(t, wget, "wget must not be called\n%s", out)
	require.Contains(t, out, "fetch: Checksum validation skipped")
	require.NotContains(t, out, fetchStrictRefusal)
	got, err := os.ReadFile(filepath.Join(work, "foo-1.tar.gz"))
	require.NoError(t, err)
	require.Equal(t, body, got)
}

// fetchNoSedPath is a PATH directory holding, as busybox applets, every tool
// the fetch script runs except wget and sed.
func fetchNoSedPath(t *testing.T) string {
	t.Helper()
	bb, err := exec.LookPath("busybox")
	credentialsRequire(t, err, "busybox")
	dir := t.TempDir()
	for _, tool := range []string{"awk", "basename", "cat", "cp", "grep", "head", "mkdir", "mktemp", "rm", "sha256sum", "sha512sum", "sort", "tar"} {
		require.NoError(t, os.Symlink(bb, filepath.Join(dir, tool)))
	}
	return dir
}

// fetch declares only wget, so without a MELANGE_SOURCE_* variable its script
// must run where sed is missing, on a cache miss and on a cache hit alike.
func TestFetchWithoutSed(t *testing.T) {
	t.Parallel()
	body := []byte("artifact\n")
	s256, _ := fetchStrictSums(body)
	with := map[string]string{"uri": fetchStrictURI, "expected-sha256": s256, "extract": "false"}

	t.Run("cache miss", func(t *testing.T) {
		t.Parallel()
		out, wget, err := fetchRunStubOnPath(t, fetchSaveStub, fetchNoSedPath(t), t.TempDir(), t.TempDir(), with, nil)
		require.NoError(t, err, out)
		require.Contains(t, wget, fetchStrictURI, out)
		require.Contains(t, out, "fetch: Expected sha256: "+s256)
	})

	t.Run("cache hit", func(t *testing.T) {
		t.Parallel()
		cache, work := t.TempDir(), t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(cache, "sha256:"+s256), body, 0o644))
		out, wget, err := fetchRunStubOnPath(t, "exit 1", fetchNoSedPath(t), work, cache, with, nil)
		require.NoError(t, err, out)
		require.Nil(t, wget, "wget must not be called\n%s", out)
		require.Contains(t, out, "sha256:"+s256+" in cache")
		require.Contains(t, out, "fetch: Expected sha256: "+s256)
		got, err := os.ReadFile(filepath.Join(work, filepath.Base(fetchStrictURI)))
		require.NoError(t, err, out)
		require.Equal(t, body, got)
	})
}

// Every strict refusal names the URI without its userinfo, query or fragment,
// including those for a URL record that matches the cleaned URI.
func TestFetchStrictRefusalsStripURI(t *testing.T) {
	t.Parallel()
	s256, _ := fetchStrictSums([]byte("artifact\n"))
	for _, tt := range []struct {
		name   string
		with   map[string]string
		cache  map[string]string
		reason string
	}{
		{
			name:   "expected-none with a checksum",
			with:   map[string]string{"expected-none": "true", "expected-sha256": s256},
			reason: "expected-none cannot be combined",
		},
		{
			name: "recorded artifact does not match its name",
			with: map[string]string{"expected-none": "true"},
			cache: map[string]string{
				"sha256:" + s256:          "swapped\n",
				"sha256:" + s256 + ".uri": fetchStrictBareURI + "\n",
			},
			reason: "the recorded artifact sha256:" + s256 + " does not match its name",
		},
		{
			name:   "recorded artifact is missing",
			with:   map[string]string{"expected-none": "true"},
			cache:  map[string]string{"sha256:" + s256 + ".uri": fetchStrictBareURI + "\n"},
			reason: "the recorded artifact sha256:" + s256 + " is missing",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cache := t.TempDir()
			for name, content := range tt.cache {
				require.NoError(t, os.WriteFile(filepath.Join(cache, name), []byte(content), 0o644))
			}
			with := map[string]string{"uri": fetchStrictURI, "extract": "false"}
			maps.Copy(with, tt.with)
			out, wget, err := fetchStrictRun(t, t.TempDir(), cache, with, fetchStrictEnv)
			require.Error(t, err, out)
			require.Nil(t, wget, "wget must not be called\n%s", out)
			require.True(t, strings.HasPrefix(out, fetchStrictRefusal+" "+fetchStrictBareURI+": "), "output must start with the refusal and the bare URI:\n%s", out)
			require.Contains(t, out, tt.reason)
			for _, leak := range []string{credentialsTestSecret, "u:", "@example.com", "?token", "#frag"} {
				require.NotContains(t, out, leak)
			}
		})
	}
}

// With only MELANGE_SOURCE_RESTORE, an expected-none fetch of a URI with
// credentials finds the artifact by the record of the cleaned URI.
func TestFetchRestoreExpectedNoneFindsCleanURIRecord(t *testing.T) {
	t.Parallel()
	body := []byte("artifact\n")
	s256, _ := fetchStrictSums(body)
	cache, work := t.TempDir(), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cache, "sha256:"+s256), body, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cache, "sha256:"+s256+".uri"), []byte(fetchStrictBareURI+"\n"), 0o644))
	out, wget, err := fetchStrictRun(t, work, cache, map[string]string{
		"uri": fetchStrictURI, "expected-none": "true", "extract": "false",
	}, map[string]string{"MELANGE_SOURCE_RESTORE": "1"})
	require.NoError(t, err, out)
	require.Nil(t, wget, "wget must not be called\n%s", out)
	require.Contains(t, out, "sha256:"+s256+" in cache, by its URL")
	got, err := os.ReadFile(filepath.Join(work, filepath.Base(fetchStrictURI)))
	require.NoError(t, err, out)
	require.Equal(t, body, got)
}
