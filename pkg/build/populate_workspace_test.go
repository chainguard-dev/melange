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
	"slices"
	"testing"

	"chainguard.dev/melange/pkg/config"
)

// publishingFS is a source directory in which another run publishes the QEMU runner's
// cache file while the walk reads: the cache directory lists a temporary file that is
// renamed before the walk can look at it.
type publishingFS struct {
	fs.FS
	cache string
}

func (p publishingFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(p.FS, name)
	if name == p.cache {
		entries = append(entries, renamedEntry{})
	}
	return entries, err
}

type renamedEntry struct{}

func (renamedEntry) Name() string               { return "melange-guest.initramfs.v2.tmp-renamed" }
func (renamedEntry) IsDir() bool                { return false }
func (renamedEntry) Type() fs.FileMode          { return 0 }
func (renamedEntry) Info() (fs.FileInfo, error) { return nil, fs.ErrNotExist }

// A build whose source directory is the working directory does not copy the QEMU
// runner's cache, which another run can write to at any time.
func TestPopulateWorkspaceSkipsQEMUCache(t *testing.T) {
	t.Chdir(t.TempDir())
	cache := filepath.Join("kernel", "x86_64", "melange-cpio")
	write := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(path), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("main.c")
	write(filepath.Join(cache, "melange-guest.initramfs.v2"))
	write(filepath.Join("kernel", "x86_64", "notes"))

	b := &Build{
		SourceDir:       ".",
		WorkspaceIgnore: ".melangeignore",
		WorkspaceDir:    t.TempDir(),
		Configuration:   &config.Configuration{},
	}
	if err := b.populateWorkspace(t.Context(), publishingFS{FS: os.DirFS("."), cache: cache}); err != nil {
		t.Fatalf("populateWorkspace() = %v", err)
	}
	for path, want := range map[string]bool{
		"main.c": true,
		filepath.Join("kernel", "x86_64", "notes"):         true,
		filepath.Join(cache, "melange-guest.initramfs.v2"): false,
	} {
		if _, err := os.Stat(filepath.Join(b.WorkspaceDir, path)); (err == nil) != want {
			t.Errorf("%s in the workspace: %v, want %v", path, err == nil, want)
		}
	}

	// The source package companion lists what the build saw: the same files.
	files, _, err := b.collectSourceDir(t.Context())
	if err != nil {
		t.Fatalf("collectSourceDir() = %v", err)
	}
	listed := make([]string, 0, len(files))
	for _, f := range files {
		listed = append(listed, f.path)
	}
	if want := []string{"kernel/x86_64/notes", "main.c"}; !slices.Equal(listed, want) {
		t.Errorf("collectSourceDir() lists %v, want %v", listed, want)
	}
}
