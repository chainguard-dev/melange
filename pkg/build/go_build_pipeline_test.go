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
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"chainguard.dev/melange/pkg/config"
)

func TestGoBuildPipelineTidyAndVendor(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping shell execution tests in short mode")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}

	tests := []struct {
		name       string
		with       map[string]string
		wantTidy   bool
		wantVendor bool
	}{
		{name: "tidy true", with: map[string]string{"tidy": "true"}, wantTidy: true},
		{name: "tidy false", with: map[string]string{"tidy": "false"}},
		{name: "tidy colon", with: map[string]string{"tidy": ":"}},
		{name: "tidy echo", with: map[string]string{"tidy": "echo"}},
		{name: "vendor true", with: map[string]string{"deps": "example.com/m", "vendor": "true"}, wantVendor: true},
		{name: "vendor false", with: map[string]string{"deps": "example.com/m", "vendor": "false"}},
		{name: "vendor colon", with: map[string]string{"deps": "example.com/m", "vendor": ":"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmp := t.TempDir()
			bin := filepath.Join(tmp, "bin")
			work := filepath.Join(tmp, "work")
			for _, d := range []string{bin, work} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(work, "go.mod"), []byte("module example.com/x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			goLog := filepath.Join(tmp, "go.log")
			fakeGo := "#!/bin/sh\necho \"$*\" >> \"$GO_LOG\"\n"
			if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fakeGo), 0o755); err != nil {
				t.Fatal(err)
			}

			with := map[string]string{
				"packages":               ".",
				"output":                 "x",
				"ignore-untracked-files": "false",
			}
			maps.Copy(with, tt.with)
			pipeline := config.Pipeline{Uses: "go/build", With: with}
			sm := &SubstitutionMap{Substitutions: map[string]string{
				config.SubstitutionTargetsContextdir: filepath.Join(tmp, "out"),
			}}
			c := &Compiled{}
			if err := c.compilePipeline(context.Background(), sm, &pipeline, nil); err != nil {
				t.Fatalf("compilePipeline: %v", err)
			}
			script := pipeline.Runs
			if len(pipeline.Pipeline) > 0 {
				script = pipeline.Pipeline[0].Runs
			}

			cmd := exec.Command("sh", "-c", "set -e\n"+script)
			cmd.Dir = work
			cmd.Env = append(os.Environ(),
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GO_LOG="+goLog,
				"HOME="+tmp,
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("script failed: %v\n%s", err, out)
			}

			logged, err := os.ReadFile(goLog)
			if err != nil {
				t.Fatal(err)
			}
			calls := string(logged)
			// Installing deps always runs go mod tidy, so only check tidy without deps.
			if tt.with["deps"] == "" {
				if got := strings.Contains(calls, "mod tidy\n"); got != tt.wantTidy {
					t.Errorf("go mod tidy ran = %v, want %v; go calls:\n%s", got, tt.wantTidy, calls)
				}
			}
			if got := strings.Contains(calls, "mod vendor\n"); got != tt.wantVendor {
				t.Errorf("go mod vendor ran = %v, want %v; go calls:\n%s", got, tt.wantVendor, calls)
			}
		})
	}
}
