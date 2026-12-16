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
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/chainguard-dev/clog/slogtest"
	"github.com/stretchr/testify/require"

	"chainguard.dev/melange/pkg/config"
)

// lenientFS is an fs.FS that, unlike fstest.MapFS, opens a path with a
// leading "/".
type lenientFS struct{ m fstest.MapFS }

func (l lenientFS) Open(name string) (fs.File, error) {
	return l.m.Open(strings.TrimPrefix(name, "/"))
}

func TestPipelineFS(t *testing.T) {
	ctx := slogtest.Context(t)

	pipelineFS := fstest.MapFS{
		"pipelines/fs-parent.yaml": {Data: []byte(`
needs:
  packages:
    - parent-dep
pipeline:
  - uses: fs/child
`)},
		"pipelines/fs/child.yaml": {Data: []byte(`
pipeline:
  - runs: echo from-fs-child
`)},
		"pipelines/fs-test.yaml": {Data: []byte(`
needs:
  packages:
    - test-dep
pipeline:
  - runs: echo from-fs-test
`)},
		"elsewhere.yaml": {Data: []byte(`
pipeline:
  - runs: echo escaped
`)},
	}

	// configuration uses fs-only definitions from every place a Compile
	// resolves one: the build pipeline, a subpackage's test and the main test.
	configuration := func() config.Configuration {
		return config.Configuration{
			Package:  config.Package{Name: "foo", Version: "1.2.3"},
			Pipeline: []config.Pipeline{{Uses: "fs-parent"}},
			Subpackages: []config.Subpackage{{
				Name: "foo-sub",
				Test: &config.Test{Pipeline: []config.Pipeline{{Uses: "fs-test"}}},
			}},
			Test: &config.Test{Pipeline: []config.Pipeline{{Uses: "fs-test"}}},
		}
	}

	t.Run("found in the fs", func(t *testing.T) {
		cfg := configuration()
		b := &Build{Configuration: &cfg, PipelineDirs: []string{"pipelines"}, PipelineFS: pipelineFS}
		require.NoError(t, b.Compile(ctx))

		require.Equal(t, "echo from-fs-child\n", cfg.Pipeline[0].Pipeline[0].Pipeline[0].Runs)
		require.Contains(t, cfg.Environment.Contents.Packages, "parent-dep")
		require.Equal(t, "echo from-fs-test\n", cfg.Subpackages[0].Test.Pipeline[0].Pipeline[0].Runs)
		require.Contains(t, cfg.Subpackages[0].Test.Environment.Contents.Packages, "test-dep")
		require.Contains(t, cfg.Test.Environment.Contents.Packages, "test-dep")
	})

	t.Run("found in the fs by a test", func(t *testing.T) {
		tt := &Test{Configuration: configuration(), PipelineDirs: []string{"pipelines"}, PipelineFS: pipelineFS}
		require.NoError(t, tt.Compile(ctx))

		got := tt.Configuration
		require.Equal(t, "echo from-fs-test\n", got.Subpackages[0].Test.Pipeline[0].Pipeline[0].Runs)
		require.Contains(t, got.Subpackages[0].Test.Environment.Contents.Packages, "test-dep")
		require.Equal(t, "echo from-fs-test\n", got.Test.Pipeline[0].Pipeline[0].Runs)
		require.Contains(t, got.Test.Environment.Contents.Packages, "test-dep")
	})

	t.Run("accepts the spellings the host file system does", func(t *testing.T) {
		c := &Compiled{PipelineDirs: []string{"pipelines"}, PipelineFS: pipelineFS}
		want := pipelineFS["pipelines/fs/child.yaml"].Data
		for _, uses := range []string{"./fs/child", "fs//child", "fs/./child"} {
			got, err := c.readUses(ctx, uses)
			require.NoError(t, err, "uses %q", uses)
			require.Equal(t, want, got, "uses %q", uses)
		}
	})

	t.Run("cleans the pipeline directory", func(t *testing.T) {
		c := &Compiled{PipelineDirs: []string{"./pipelines"}, PipelineFS: pipelineFS}
		got, err := c.readUses(ctx, "fs/child")
		require.NoError(t, err)
		require.Equal(t, pipelineFS["pipelines/fs/child.yaml"].Data, got)
	})

	t.Run("skips a pipeline directory that is not a valid fs path", func(t *testing.T) {
		// lenientFS opens "/pipelines/..." as "pipelines/...", so only the
		// skip keeps an absolute directory from being read.
		c := &Compiled{PipelineDirs: []string{"/pipelines"}, PipelineFS: lenientFS{pipelineFS}}
		_, err := c.readUses(ctx, "fs/child")
		require.ErrorContains(t, err, "unable to load pipeline")
	})

	t.Run("falls back to the embedded pipelines", func(t *testing.T) {
		c := &Compiled{PipelineDirs: []string{"pipelines", "/not/a/valid/fs/path"}, PipelineFS: pipelineFS}
		got, err := c.readUses(ctx, "fetch")
		require.NoError(t, err)

		want, err := PipelinesFS.ReadFile("pipelines/fetch.yaml")
		require.NoError(t, err)
		require.Equal(t, want, got)
	})

	t.Run("refuses a uses that leaves its directory", func(t *testing.T) {
		c := &Compiled{PipelineDirs: []string{"pipelines"}, PipelineFS: pipelineFS}
		for _, uses := range []string{"../elsewhere", "fs/../../elsewhere", "/elsewhere"} {
			_, err := c.readUses(ctx, uses)
			require.ErrorContains(t, err, "resolves outside pipeline directory", "uses %q", uses)
		}
	})

	t.Run("does not share parsed definitions between file systems", func(t *testing.T) {
		compile := func(runs string) string {
			fsys := fstest.MapFS{"pipelines/fs-shared.yaml": {Data: []byte("pipeline:\n  - runs: " + runs + "\n")}}
			cfg := &config.Configuration{
				Package:  config.Package{Name: "foo", Version: "1.2.3"},
				Pipeline: []config.Pipeline{{Uses: "fs-shared"}},
			}
			b := &Build{Configuration: cfg, PipelineDirs: []string{"pipelines"}, PipelineFS: fsys}
			require.NoError(t, b.Compile(ctx))
			return cfg.Pipeline[0].Pipeline[0].Runs
		}
		require.Equal(t, "echo one\n", compile("echo one"))
		require.Equal(t, "echo two\n", compile("echo two"))
	})

	t.Run("reads the host file system without one", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "disk-only.yaml"), []byte("pipeline:\n  - runs: echo from-disk\n"), 0o600))

		cfg := &config.Configuration{
			Package:  config.Package{Name: "foo", Version: "1.2.3"},
			Pipeline: []config.Pipeline{{Uses: "disk-only"}},
		}
		b := &Build{Configuration: cfg, PipelineDirs: []string{dir}}
		require.NoError(t, b.Compile(ctx))
		require.Equal(t, "echo from-disk\n", cfg.Pipeline[0].Pipeline[0].Runs)
	})
}
