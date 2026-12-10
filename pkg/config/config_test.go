package config

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chainguard-dev/clog/slogtest"
	"github.com/google/go-cmp/cmp"
	purl "github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/require"

	"chainguard.dev/melange/pkg/sbom"
)

func Test_validateCPE(t *testing.T) {
	cases := []struct {
		name    string
		cpe     CPE
		wantErr bool
	}{
		{
			name:    "minimally valid",
			cpe:     CPE{Vendor: "b", Product: "c"},
			wantErr: false,
		},
		{
			name:    "product without vendor",
			cpe:     CPE{Product: "c"},
			wantErr: true,
		},
		{
			name:    "vendor without product",
			cpe:     CPE{Vendor: "b"},
			wantErr: true,
		},
		{
			name:    "valid with additional fields set",
			cpe:     CPE{Part: "a", Vendor: "b", Product: "c", TargetSW: "d", TargetHW: "e"},
			wantErr: false,
		},
		{
			name:    "invalid part",
			cpe:     CPE{Part: "h", Vendor: "b", Product: "c"},
			wantErr: true,
		},
		{
			name:    "invalid characters",
			cpe:     CPE{Vendor: "b", Product: "c:5"},
			wantErr: true,
		},
		{
			name:    "more invalid characters",
			cpe:     CPE{Vendor: "B!", Product: "c"},
			wantErr: true,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			err := validateCPE(tt.cpe)
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_applySubstitution(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(os.TempDir(), "melange-test-applySubstitutionsInProvides")
	if err := os.WriteFile(fp, []byte(`
package:
  name: replacement-provides
  version: 0.0.1
  epoch: 7
  description: example using a replacement in provides
  dependencies:
    runtime:
      - ${{package.name}}-config
      - ${{vars.bar}}
      - other-package=${{package.version}}
    provides:
      - replacement-provides-version=${{package.version}}
      - replacement-provides-foo=${{vars.foo}}
      - replacement-provides-bar=${{vars.bar}}
      - replacement-provides=${{package.full-version}}

environment:
  contents:
    packages:
      - dep~${{package.version}}

vars:
  foo: FOO
  bar: BAR

var-transforms:
  - from: ${{package.version}}
    match: ^(\d+\.\d+)\.\d+$
    replace: "$1"
    to: short-package-version

subpackages:
  - name: subpackage-${{vars.short-package-version}}
    dependencies:
      runtime:
        - ${{package.name}}-config-${{package.version}}
        - ${{vars.foo}}
        - other-package=${{package.version}}
        - replacement-provides-${{vars.short-package-version}}
      provides:
        - subpackage-version=${{package.version}}
        - subpackage-foo=${{vars.foo}}
        - subpackage-bar=${{vars.bar}}
      replaces:
        - james=${{package.name}}
    test:
      pipeline:
        - runs: echo "${{subpkg.name}} test case"
        - runs: echo "context.name=${{context.name}}"

test:
  environment:
    contents:
      packages:
        - ${{package.name}}-config
        - replacement-provides-${{vars.short-package-version}}
    environment:
      LD_LIBRARY_PATH: "/usr/local/${{vars.foo}}"
  pipeline:
    - runs: "echo context.name=${{context.name}}"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}
	require.Equal(t, []string{
		"replacement-provides-version=0.0.1",
		"replacement-provides-foo=FOO",
		"replacement-provides-bar=BAR",
		"replacement-provides=0.0.1-r7",
	}, cfg.Package.Dependencies.Provides)

	require.Equal(t, []string{
		"subpackage-version=0.0.1",
		"subpackage-foo=FOO",
		"subpackage-bar=BAR",
	}, cfg.Subpackages[0].Dependencies.Provides)

	require.Equal(t, []string{
		"replacement-provides-config",
		"BAR",
		"other-package=0.0.1",
	}, cfg.Package.Dependencies.Runtime)

	require.Equal(t, []string{
		"replacement-provides-config-0.0.1",
		"FOO",
		"other-package=0.0.1",
		"replacement-provides-0.0",
	}, cfg.Subpackages[0].Dependencies.Runtime)

	require.Equal(t, []string{
		"james=replacement-provides",
	}, cfg.Subpackages[0].Dependencies.Replaces)

	require.Equal(t, []string{
		"dep~0.0.1",
	}, cfg.Environment.Contents.Packages)

	require.Equal(t, []string{
		"replacement-provides-config",
		"replacement-provides-0.0",
	}, cfg.Test.Environment.Contents.Packages)

	require.Equal(t, cfg.Subpackages[0].Name, "subpackage-0.0")

	require.Equal(t, "/usr/local/FOO", cfg.Test.Environment.Environment["LD_LIBRARY_PATH"])
}

// ParseConfiguration rebuilds pipelines, tests and subpackages field by field,
// so capabilities written inline in a manifest have to survive that rebuild the
// same way needs.packages does.
func Test_capabilitiesSurviveParsing(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(t.TempDir(), "melange.yaml")
	if err := os.WriteFile(fp, []byte(`
package:
  name: caps-parsing
  version: 0.0.1
  epoch: 0
  description: capabilities survive parsing

capabilities:
  add:
    - CAP_NET_ADMIN

pipeline:
  - needs:
      packages:
        - wget
      capabilities:
        add:
          - CAP_SYS_ADMIN
    runs: echo hi

test:
  capabilities:
    add:
      - CAP_SYS_PTRACE
  pipeline:
    - needs:
        capabilities:
          add:
            - CAP_SYS_CHROOT
      runs: echo test

subpackages:
  - name: caps-parsing-sub
    pipeline:
      - needs:
          capabilities:
            add:
              - CAP_MKNOD
        runs: echo sub
    test:
      capabilities:
        add:
          - CAP_SYS_NICE
      pipeline:
        - needs:
            capabilities:
              add:
                - CAP_SYS_TIME
          runs: echo sub test
`), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}

	require.Equal(t, []string{"CAP_NET_ADMIN"}, cfg.Capabilities.Add)
	require.Equal(t, []string{"wget"}, cfg.Pipeline[0].Needs.Packages)
	require.Equal(t, []string{"CAP_SYS_ADMIN"}, cfg.Pipeline[0].Needs.Capabilities.Add)

	require.Equal(t, []string{"CAP_SYS_PTRACE"}, cfg.Test.Capabilities.Add)
	require.Equal(t, []string{"CAP_SYS_CHROOT"}, cfg.Test.Pipeline[0].Needs.Capabilities.Add)

	sp := cfg.Subpackages[0]
	require.Equal(t, []string{"CAP_MKNOD"}, sp.Pipeline[0].Needs.Capabilities.Add)
	require.Equal(t, []string{"CAP_SYS_NICE"}, sp.Test.Capabilities.Add)
	require.Equal(t, []string{"CAP_SYS_TIME"}, sp.Test.Pipeline[0].Needs.Capabilities.Add)
}

func Test_updateBlockVarSubstitution(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(os.TempDir(), "melange-test-updateBlockVarSubstitution")
	if err := os.WriteFile(fp, []byte(`
package:
  name: test-update-vars
  version: 1.2.3
  epoch: 0
  description: test variable substitution in update block

vars:
  stream: "1.2"

update:
  enabled: true
  github:
    identifier: myorg/${{package.name}}
    tag-filter-prefix: v${{vars.stream}}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}

	require.True(t, cfg.Update.Enabled)

	// GitHub monitor fields should have vars resolved
	require.NotNil(t, cfg.Update.GitHubMonitor)
	require.Equal(t, "myorg/test-update-vars", cfg.Update.GitHubMonitor.Identifier)
	require.Equal(t, "v1.2", cfg.Update.GitHubMonitor.TagFilterPrefix)
}

func Test_updateBlockVarSubstitutionGitMonitor(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(os.TempDir(), "melange-test-updateBlockVarSubstitutionGit")
	if err := os.WriteFile(fp, []byte(`
package:
  name: test-update-vars-git
  version: 5.0.0
  epoch: 0
  description: test variable substitution in update block with git monitor

vars:
  prefix: release-

update:
  enabled: true
  git:
    tag-filter-prefix: ${{vars.prefix}}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}

	require.NotNil(t, cfg.Update.GitMonitor)
	require.Equal(t, "release-", cfg.Update.GitMonitor.TagFilterPrefix)
}

func Test_rangeSubstitutions(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(os.TempDir(), "melange-test-applySubstitutionsInProvides")
	if err := os.WriteFile(fp, []byte(`
package:
  name: range-substitutions
  version: 0.0.1
  epoch: 7
  description: example using a range in subpackages

data:
  - name: I-am-a-range
    items:
      a: A
      b: B

subpackages:
  - range: I-am-a-range
    name: ${{range.key}}
    description: ${{range.value}}
    options:
      no-provides: true
    dependencies:
      runtime:
        - wow-some-kinda-dynamically-linked-library-i-guess=1.0
    test:
      environment:
        contents:
          packages:
            - python3
            - ${{range.value}}-default-jvm
            - R
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}
	require.Equal(t, cfg.Subpackages[0].Dependencies.Runtime[0], "wow-some-kinda-dynamically-linked-library-i-guess=1.0")
	require.True(t, cfg.Subpackages[0].Options.NoProvides)
	require.Equal(t, cfg.Subpackages[0].Test.Environment.Contents.Packages[1], "A-default-jvm")
}

func Test_rangeSubstitutionsPriorities(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(os.TempDir(), "melange-test-applySubstitutionsInRangePriorities")
	if err := os.WriteFile(fp, []byte(`
package:
  name: range-substitutions
  version: 0.0.1
  epoch: 7
  description: example using a range in subpackages

data:
  - name: I-am-a-range
    items:
      a: 10
      b: 20

vars:
  buildLocation: "/home/build/foo"

subpackages:
  - range: I-am-a-range
    name: ${{range.key}}
    description: Check priorities are ${{range.value}}
    dependencies:
      provider-priority: ${{range.value}}
      replaces-priority: ${{range.value}}
      runtime:
        - wow-some-kinda-dynamically-linked-library-i-guess=1.0
    pipeline:
      - needs:
          packages:
            - ${{range.key}}
        working-directory: ${{vars.buildLocation}}/subdir/${{range.key}}/${{range.value}}
        runs: |
          echo "$PWD"
        pipeline:
          - runs: exit 1
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}
	require.Equal(t, cfg.Subpackages[0].Dependencies.ProviderPriority, "10")
	require.Equal(t, cfg.Subpackages[0].Dependencies.ReplacesPriority, "10")
	require.Equal(t, cfg.Subpackages[0].Pipeline[0].WorkDir, "/home/build/foo/subdir/a/10")
	require.Equal(t, cfg.Subpackages[1].Pipeline[0].WorkDir, "/home/build/foo/subdir/b/20")
	require.Equal(t, cfg.Subpackages[0].Pipeline[0].Needs.Packages[0], "a")
	require.Equal(t, cfg.Subpackages[1].Pipeline[0].Needs.Packages[0], "b")
	require.Equal(t, cfg.Subpackages[0].Pipeline[0].Pipeline[0].Runs, "exit 1")
	require.Equal(t, cfg.Subpackages[1].Pipeline[0].Pipeline[0].Runs, "exit 1")
}

func Test_propagatePipelines(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(os.TempDir(), "melange-test-propagatePipelines")
	if err := os.WriteFile(fp, []byte(`
package:
  name: propagate-pipelines
  version: 0.0.1
  epoch: 1
  description: example testing propagation of child pipelines

pipeline:
  - environment:
      foo: FOO
      bar: BAR
    pipeline:
      - environment:
          foo: BAR
          baz: BAZ

subpackages:
  - name: subpackage
    pipeline:
    - environment:
        foo: FOO
        bar: BAR
      pipeline:
      - environment:
          foo: BAR
          baz: BAZ
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}

	require.Equal(t, map[string]string{"foo": "FOO", "bar": "BAR"}, cfg.Pipeline[0].Environment)
	require.Equal(t, map[string]string{"foo": "BAR", "bar": "BAR", "baz": "BAZ"}, cfg.Pipeline[0].Pipeline[0].Environment)
	require.Equal(t, map[string]string{"foo": "FOO", "bar": "BAR"}, cfg.Subpackages[0].Pipeline[0].Environment)
	require.Equal(t, map[string]string{"foo": "BAR", "bar": "BAR", "baz": "BAZ"}, cfg.Subpackages[0].Pipeline[0].Pipeline[0].Environment)
}

func Test_propagateWorkingDirectory(t *testing.T) {
	ctx := slogtest.Context(t)
	fp := filepath.Join(os.TempDir(), "melange-test-propagateWorkingDirectory")
	if err := os.WriteFile(fp, []byte(`
package:
  name: propagate-workdir
  version: 0.0.1
  epoch: 1
  description: example testing propagation of working directory

pipeline:
  - working-directory: /home/build/foo
    pipeline:
      - runs: pwd

  - working-directory: /home/build/bar
    pipeline:
      - working-directory: /home/build/baz
        pipeline:
          - runs: pwd
          - runs: pwd
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}

	require.Equal(t, "/home/build/foo", cfg.Pipeline[0].WorkDir)
	require.Equal(t, "/home/build/foo", cfg.Pipeline[0].Pipeline[0].WorkDir)
	require.Equal(t, "/home/build/bar", cfg.Pipeline[1].WorkDir)
	require.Equal(t, "/home/build/baz", cfg.Pipeline[1].Pipeline[0].WorkDir)
	require.Equal(t, "/home/build/baz", cfg.Pipeline[1].Pipeline[0].Pipeline[0].WorkDir)
	require.Equal(t, "/home/build/baz", cfg.Pipeline[1].Pipeline[0].Pipeline[1].WorkDir)
}

func Test_propagateWorkingDirectoryToUsesNodes(t *testing.T) {
	ctx := slogtest.Context(t)
	fp := filepath.Join(os.TempDir(), "melange-test-propagateWorkingDirectory")
	if err := os.WriteFile(fp, []byte(`
package:
  name: propagate-workdir
  version: 0.0.1
  epoch: 1
  description: example testing propagation of working directory

pipeline:
  - working-directory: /home/build/foo
    pipeline:
      - runs: pwd

  - working-directory: /home/build/bar
    pipeline:
      - working-directory: /home/build/baz
        pipeline:
          - runs: pwd
          - runs: pwd
          - uses: fetch
            with:
              uri: https://example.com/foo-${{package.version}}.zip
              expected-sha256: 123456
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}

	require.Equal(t, "/home/build/foo", cfg.Pipeline[0].WorkDir)
	require.Equal(t, "/home/build/foo", cfg.Pipeline[0].Pipeline[0].WorkDir)
	require.Equal(t, "/home/build/bar", cfg.Pipeline[1].WorkDir)
	require.Equal(t, "/home/build/baz", cfg.Pipeline[1].Pipeline[0].WorkDir)
	require.Equal(t, "/home/build/baz", cfg.Pipeline[1].Pipeline[0].Pipeline[0].WorkDir)
	require.Equal(t, "/home/build/baz", cfg.Pipeline[1].Pipeline[0].Pipeline[1].WorkDir)
	require.Equal(t, "/home/build/baz", cfg.Pipeline[1].Pipeline[0].Pipeline[2].WorkDir)
	require.Equal(t, "https://example.com/foo-0.0.1.zip", cfg.Pipeline[1].Pipeline[0].Pipeline[2].With["uri"])
}

func Test_packageAnnotations(t *testing.T) {
	ctx := slogtest.Context(t)
	fp := filepath.Join(os.TempDir(), "melange-test-packageAnnotations")
	if err := os.WriteFile(fp, []byte(`
package:
  name: annotations-workdir
  version: 0.0.1
  epoch: 1
  annotations:
    cgr.dev/ecosystem: python

`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}

	require.Equal(t, "python", cfg.Package.Annotations["cgr.dev/ecosystem"])
}

func Test_subpackageAnnotations(t *testing.T) {
	ctx := slogtest.Context(t)
	fp := filepath.Join(os.TempDir(), "melange-test-subpackageAnnotations")
	if err := os.WriteFile(fp, []byte(`
package:
  name: parent
  version: 0.0.1
  epoch: 1

subpackages:
  - name: parent-docs
    annotations:
      cgr.dev/ecosystem: docs
      cgr.dev/component: manual

`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}

	require.Len(t, cfg.Subpackages, 1)
	require.Equal(t, "docs", cfg.Subpackages[0].Annotations["cgr.dev/ecosystem"])
	require.Equal(t, "manual", cfg.Subpackages[0].Annotations["cgr.dev/component"])
	require.Nil(t, cfg.Package.Annotations, "subpackage annotations must not leak into parent")
}

func TestDuplicateSubpackage(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(os.TempDir(), "melange-test-applySubstitutionsInProvides")
	if err := os.WriteFile(fp, []byte(`
package:
  name: dupe-subpackage
  version: 0.0.1
  epoch: 8
  description: example using a two subpackages with same name

data:
  - name: I-am-a-range
    items:
      a: ""
      b: ""

subpackages:
  - name: subpackage
    range: I-am-a-range
    pipeline:
      - runs: echo "I am a subpackage for ${{range.key}"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseConfiguration(ctx, fp); err == nil {
		t.Errorf("configuration should have failed to validate, got: %v", err)
	}
}

func TestValidatePipelines(t *testing.T) {
	tests := []struct {
		name    string
		p       []Pipeline
		wantErr bool
	}{
		{
			name: "valid pipeline with uses",
			p: []Pipeline{
				{Uses: "build", With: map[string]string{"param": "value"}},
			},
			wantErr: false,
		},
		{
			name: "invalid pipeline with with but no uses",
			p: []Pipeline{
				{With: map[string]string{"param": "value"}},
			},
			wantErr: true,
		},
		{
			name: "invalid pipeline with both uses and runs",
			p: []Pipeline{
				{Uses: "deploy", Runs: "somescript.sh"},
			},
			wantErr: true,
		},
		{
			name: "invalid pipeline with both with and runs",
			p: []Pipeline{
				{Runs: "somescript.sh", With: map[string]string{"param": "value"}},
			},
			wantErr: true,
		},

		{
			name: "invalid pipeline with both uses and pipeline",
			p: []Pipeline{
				{Uses: "deploy", Pipeline: []Pipeline{{Runs: "somescript.sh"}}},
			},
			wantErr: false, // only a warning.
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := slogtest.Context(t)
			err := validatePipelines(ctx, tt.p)
			if (err != nil) != tt.wantErr {
				t.Errorf("validatePipelines() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestGetScheduleMessage(t *testing.T) {
	tests := []struct {
		schedule Schedule
		expected string
		err      bool
	}{
		{Schedule{Period: Daily}, "Scheduled daily update check", false},
		{Schedule{Period: Weekly}, "Scheduled weekly update check", false},
		{Schedule{Period: Monthly}, "Scheduled monthly update check", false},
		{Schedule{Period: "yearly"}, "", true},
	}

	for _, test := range tests {
		result, err := test.schedule.GetScheduleMessage()
		if (err != nil) != test.err {
			t.Errorf("GetScheduleMessage(%v) returned error %v, expected error: %v", test.schedule, err, test.err)
		}
		if result != test.expected {
			t.Errorf("GetScheduleMessage(%v) = %v, expected %v", test.schedule, result, test.expected)
		}
	}
}

func TestGetGitSBOMPackage(t *testing.T) {
	testCases := []struct {
		name            string
		repo            string
		tag             string
		expectedCommit  string
		idComponents    []string
		licenseDeclared string
		supplier        string
		expected        *sbom.Package
		expectError     bool
	}{
		{
			name:            "github repo with tag",
			repo:            "https://github.com/chainguard-dev/melange",
			tag:             "v1.0.0",
			expectedCommit:  "",
			idComponents:    []string{"test-id"},
			licenseDeclared: "Apache-2.0",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:     []string{"test-id"},
				Name:             "melange",
				Version:          "v1.0.0",
				LicenseDeclared:  "Apache-2.0",
				Namespace:        "chainguard-dev",
				PURL:             &purl.PackageURL{Type: "github", Namespace: "chainguard-dev", Name: "melange", Version: "v1.0.0"},
				DownloadLocation: "https://github.com/chainguard-dev/melange/archive/v1.0.0.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "github repo with commit",
			repo:            "https://github.com/chainguard-dev/melange",
			tag:             "",
			expectedCommit:  "b5d6dcba7c835d8520b06c7f35e747d896c50b61",
			idComponents:    []string{"test-id"},
			licenseDeclared: "Apache-2.0",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:     []string{"test-id"},
				Name:             "melange",
				Version:          "b5d6dcba7c835d8520b06c7f35e747d896c50b61",
				LicenseDeclared:  "Apache-2.0",
				Namespace:        "chainguard-dev",
				PURL:             &purl.PackageURL{Type: "github", Namespace: "chainguard-dev", Name: "melange", Version: "b5d6dcba7c835d8520b06c7f35e747d896c50b61"},
				DownloadLocation: "https://github.com/chainguard-dev/melange/archive/b5d6dcba7c835d8520b06c7f35e747d896c50b61.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "github repo with both tag and commit",
			repo:            "https://github.com/chainguard-dev/melange",
			tag:             "v1.0.0",
			expectedCommit:  "b5d6dcba7c835d8520b06c7f35e747d896c50b61",
			idComponents:    []string{"test-id"},
			licenseDeclared: "Apache-2.0",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:     []string{"test-id"},
				Name:             "melange",
				Version:          "v1.0.0",
				LicenseDeclared:  "Apache-2.0",
				Namespace:        "chainguard-dev",
				PURL:             &purl.PackageURL{Type: "github", Namespace: "chainguard-dev", Name: "melange", Version: "v1.0.0"},
				DownloadLocation: "https://github.com/chainguard-dev/melange/archive/b5d6dcba7c835d8520b06c7f35e747d896c50b61.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "gitlab.com repo with tag",
			repo:            "https://gitlab.com/gitlab-org/gitlab",
			tag:             "v15.11.0",
			expectedCommit:  "",
			idComponents:    []string{"test-id"},
			licenseDeclared: "MIT",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "gitlab-org/gitlab",
				Version:         "v15.11.0",
				LicenseDeclared: "MIT",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "gitlab-org/gitlab",
					Version:    "v15.11.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git+https://gitlab.com/gitlab-org/gitlab"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/g/6fc8277be731c24196adfdfbbf4fab5a760941f1808efc8e2f37d1fae8b44ac3-v15.11.0.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "gitlab.com repo with commit",
			repo:            "https://gitlab.com/gitlab-org/gitlab",
			tag:             "",
			expectedCommit:  "dd88f2ad62eeb81cf3562eb8284e3c97d3e94a8a",
			idComponents:    []string{"test-id"},
			licenseDeclared: "MIT",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "gitlab-org/gitlab",
				Version:         "dd88f2ad62eeb81cf3562eb8284e3c97d3e94a8a",
				LicenseDeclared: "MIT",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "gitlab-org/gitlab",
					Version:    "dd88f2ad62eeb81cf3562eb8284e3c97d3e94a8a",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git+https://gitlab.com/gitlab-org/gitlab@dd88f2ad62eeb81cf3562eb8284e3c97d3e94a8a"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/g/6fc8277be731c24196adfdfbbf4fab5a760941f1808efc8e2f37d1fae8b44ac3-dd88f2ad62eeb81cf3562eb8284e3c97d3e94a8a.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "gitlab.com repo with both tag and commit",
			repo:            "https://gitlab.com/gitlab-org/gitlab",
			tag:             "v15.11.0",
			expectedCommit:  "dd88f2ad62eeb81cf3562eb8284e3c97d3e94a8a",
			idComponents:    []string{"test-id"},
			licenseDeclared: "MIT",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "gitlab-org/gitlab",
				Version:         "v15.11.0",
				LicenseDeclared: "MIT",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "gitlab-org/gitlab",
					Version:    "v15.11.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git+https://gitlab.com/gitlab-org/gitlab@dd88f2ad62eeb81cf3562eb8284e3c97d3e94a8a"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/g/6fc8277be731c24196adfdfbbf4fab5a760941f1808efc8e2f37d1fae8b44ac3-dd88f2ad62eeb81cf3562eb8284e3c97d3e94a8a.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "custom gitlab instance with tag",
			repo:            "https://gitlab.foo.bar/some-org/some-project",
			tag:             "v2.3.4",
			expectedCommit:  "",
			idComponents:    []string{"test-id"},
			licenseDeclared: "BSD-3-Clause",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "some-org/some-project",
				Version:         "v2.3.4",
				LicenseDeclared: "BSD-3-Clause",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "some-org/some-project",
					Version:    "v2.3.4",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git+https://gitlab.foo.bar/some-org/some-project"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/s/4f7d9783d9d4ff72139aa427cb411b0a63413df38f9a586e0ea358366d5cacdd-v2.3.4.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "custom gitlab instance with commit",
			repo:            "https://gitlab.foo.bar/some-org/some-project",
			tag:             "",
			expectedCommit:  "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
			idComponents:    []string{"test-id"},
			licenseDeclared: "BSD-3-Clause",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "some-org/some-project",
				Version:         "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
				LicenseDeclared: "BSD-3-Clause",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "some-org/some-project",
					Version:    "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git+https://gitlab.foo.bar/some-org/some-project@1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/s/4f7d9783d9d4ff72139aa427cb411b0a63413df38f9a586e0ea358366d5cacdd-1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "custom gitlab instance with both tag and commit",
			repo:            "https://gitlab.foo.bar/some-org/some-project",
			tag:             "v2.3.4",
			expectedCommit:  "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
			idComponents:    []string{"test-id"},
			licenseDeclared: "BSD-3-Clause",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "some-org/some-project",
				Version:         "v2.3.4",
				LicenseDeclared: "BSD-3-Clause",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "some-org/some-project",
					Version:    "v2.3.4",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git+https://gitlab.foo.bar/some-org/some-project@1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/s/4f7d9783d9d4ff72139aa427cb411b0a63413df38f9a586e0ea358366d5cacdd-1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "undentifiable gitlab instance with both tag and commit",
			repo:            "https://code.videolan.org/videolan/dav1d",
			tag:             "1.5.1",
			expectedCommit:  "42b2b24fb8819f1ed3643aa9cf2a62f03868e3aa",
			idComponents:    []string{"test-id"},
			licenseDeclared: "BSD-3-Clause",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "videolan/dav1d",
				Version:         "1.5.1",
				LicenseDeclared: "BSD-3-Clause",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "videolan/dav1d",
					Version:    "1.5.1",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git+https://code.videolan.org/videolan/dav1d@42b2b24fb8819f1ed3643aa9cf2a62f03868e3aa"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/v/6e7cc395f547880c194fa2249f40c6ea5fc395f655cf033fa8d8e0641c94dd2c-42b2b24fb8819f1ed3643aa9cf2a62f03868e3aa.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "generic git repo with tag",
			repo:            "https://git.example.com/custom-org/custom-project",
			tag:             "v3.2.1",
			expectedCommit:  "",
			idComponents:    []string{"test-id"},
			licenseDeclared: "LGPL-2.1",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "custom-org/custom-project",
				Version:         "v3.2.1",
				LicenseDeclared: "LGPL-2.1",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "custom-org/custom-project",
					Version:    "v3.2.1",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git+https://git.example.com/custom-org/custom-project"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/c/96d75acab51420a1b54afcc15734f3c5e67aee89a2e73f226000bc308ff09789-v3.2.1.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "generic git repo with commit",
			repo:            "https://git.example.com/custom-org/custom-project",
			tag:             "",
			expectedCommit:  "abcdef0123456789abcdef0123456789abcdef01",
			idComponents:    []string{"test-id"},
			licenseDeclared: "LGPL-2.1",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "custom-org/custom-project",
				Version:         "abcdef0123456789abcdef0123456789abcdef01",
				LicenseDeclared: "LGPL-2.1",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "custom-org/custom-project",
					Version:    "abcdef0123456789abcdef0123456789abcdef01",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git+https://git.example.com/custom-org/custom-project@abcdef0123456789abcdef0123456789abcdef01"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/c/96d75acab51420a1b54afcc15734f3c5e67aee89a2e73f226000bc308ff09789-abcdef0123456789abcdef0123456789abcdef01.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "generic git repo with both tag and commit",
			repo:            "https://git.example.com/custom-org/custom-project",
			tag:             "v3.2.1",
			expectedCommit:  "abcdef0123456789abcdef0123456789abcdef01",
			idComponents:    []string{"test-id"},
			licenseDeclared: "LGPL-2.1",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "custom-org/custom-project",
				Version:         "v3.2.1",
				LicenseDeclared: "LGPL-2.1",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "custom-org/custom-project",
					Version:    "v3.2.1",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git+https://git.example.com/custom-org/custom-project@abcdef0123456789abcdef0123456789abcdef01"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/c/96d75acab51420a1b54afcc15734f3c5e67aee89a2e73f226000bc308ff09789-abcdef0123456789abcdef0123456789abcdef01.tar.gz",
			},
			expectError: false,
		},
		{
			name:            "generic git repo with git scheme with both tag and commit",
			repo:            "git://git.example.com/custom-project",
			tag:             "v3.2.1",
			expectedCommit:  "abcdef0123456789abcdef0123456789abcdef01",
			idComponents:    []string{"test-id"},
			licenseDeclared: "LGPL-2.1",
			supplier:        "wolfi",
			expected: &sbom.Package{
				IDComponents:    []string{"test-id"},
				Name:            "custom-project",
				Version:         "v3.2.1",
				LicenseDeclared: "LGPL-2.1",
				Namespace:       "wolfi",
				PURL: &purl.PackageURL{
					Type:       "generic",
					Name:       "custom-project",
					Version:    "v3.2.1",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"vcs_url": "git://git.example.com/custom-project@abcdef0123456789abcdef0123456789abcdef01"}),
				},
				DownloadLocation: "https://tarballs.cgr.dev/c/a37e698130227f6921f1963616a45dc5337f7249cc00c53e6b80f5a44bf01fd7-abcdef0123456789abcdef0123456789abcdef01.tar.gz",
			},
			expectError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pkg, err := getGitSBOMPackage(tc.repo, tc.tag, tc.expectedCommit, tc.idComponents, tc.licenseDeclared, tc.supplier)
			if tc.expectError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, pkg)

			// Using require.Equal for PURL separately because its fields may need special comparison
			require.Equal(t, tc.expected.PURL.Type, pkg.PURL.Type)
			require.Equal(t, tc.expected.PURL.Namespace, pkg.PURL.Namespace)
			require.Equal(t, tc.expected.PURL.Name, pkg.PURL.Name)
			require.Equal(t, tc.expected.PURL.Version, pkg.PURL.Version)
			if tc.expected.PURL.Qualifiers != nil {
				require.Equal(t, tc.expected.PURL.Qualifiers, pkg.PURL.Qualifiers)
			}

			// Compare other fields
			require.Equal(t, tc.expected.Name, pkg.Name)
			require.Equal(t, tc.expected.Version, pkg.Version)
			require.Equal(t, tc.expected.LicenseDeclared, pkg.LicenseDeclared)
			require.Equal(t, tc.expected.Namespace, pkg.Namespace)
			require.Equal(t, tc.expected.DownloadLocation, pkg.DownloadLocation)
		})
	}
}

func TestSBOMPackageForUpstreamSource_GitArchive(t *testing.T) {
	const (
		archivePath = "charts/iamguarded/charts/common"
		commit      = "c64abdbdd120a5fb2e1474ec7243c90ffce7f79c"
		supplier    = "wolfi"
	)

	testCases := []struct {
		name     string
		with     map[string]string
		uniqueID string
		// nil means we expect no SBOM package (nil, nil).
		wantPackage bool
		wantIDTail  []string
	}{
		{
			name:        "path and expected-commit",
			with:        map[string]string{"path": archivePath, "expected-commit": commit},
			uniqueID:    "0",
			wantPackage: true,
			wantIDTail:  []string{"Source", archivePath, commit, "0"},
		},
		{
			name:        "path and expected-commit without uniqueID",
			with:        map[string]string{"path": archivePath, "expected-commit": commit},
			uniqueID:    "",
			wantPackage: true,
			wantIDTail:  []string{"Source", archivePath, commit},
		},
		{
			// The build backfills expected-commit, but if it is somehow absent
			// there is no immutable identifier to record, so emit nothing.
			name:        "path without expected-commit",
			with:        map[string]string{"path": archivePath},
			uniqueID:    "0",
			wantPackage: false,
		},
		{
			name:        "expected-commit without path",
			with:        map[string]string{"expected-commit": commit},
			uniqueID:    "0",
			wantPackage: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p := Pipeline{Uses: "git-archive", With: tc.with}

			pkg, err := p.SBOMPackageForUpstreamSource("Apache-2.0", supplier, tc.uniqueID)
			require.NoError(t, err)

			if !tc.wantPackage {
				require.Nil(t, pkg)
				return
			}

			require.NotNil(t, pkg)
			require.Equal(t, archivePath, pkg.Name)
			require.Equal(t, commit, pkg.Version)
			require.Equal(t, supplier, pkg.Namespace)
			require.Equal(t, "SOURCE", pkg.PrimaryPurpose)
			require.Equal(t, tc.wantIDTail, pkg.IDComponents)

			// PURL: generic type keyed on path + commit. Build the expected
			// value the same way the implementation does so normalization
			// matches exactly.
			wantPURL := &purl.PackageURL{Type: "generic", Name: archivePath, Version: commit}
			require.NoError(t, wantPURL.Normalize())
			require.Equal(t, wantPURL.Type, pkg.PURL.Type)
			require.Equal(t, wantPURL.Name, pkg.PURL.Name)
			require.Equal(t, wantPURL.Version, pkg.PURL.Version)
		})
	}
}

func TestSetCap(t *testing.T) {
	tests := []struct {
		setcap []Capability
		err    bool
	}{
		{
			[]Capability{
				{
					Path:   "/bar",
					Add:    map[string]string{"cap_net_bind_service": "+eip"},
					Reason: "Needed for package foo because xyz",
				},
			},
			false,
		},
		{
			[]Capability{
				{
					Path:   "/bar",
					Add:    map[string]string{"cap_net_raw": "+eip"},
					Reason: "Needed for package baz because xyz",
				},
			},
			false,
		},
		{
			[]Capability{
				{
					Path:   "/bar",
					Add:    map[string]string{"cap_net_raw,cap_net_admin,cap_net_bind_service": "+ep"},
					Reason: "Valid combination of three capabilities on a single line",
				},
			},
			false,
		},
		{
			[]Capability{
				{
					Path: "/bar",
					Add: map[string]string{
						"cap_net_raw":          "+ep",
						"cap_net_admin":        "+ep",
						"cap_net_bind_service": "+ep",
					},
					Reason: "Valid combination of three capabilities on separate lines",
				},
			},
			false,
		},
		{
			[]Capability{
				{
					Path: "/foo",
					Add: map[string]string{
						"cap_net_raw": "+ep",
					},
					Reason: "First package in a multi-package, multi-capability capability addition.",
				},
				{
					Path: "/bar",
					Add: map[string]string{
						"cap_net_admin":        "+ep",
						"cap_net_bind_service": "+ep",
					},
					Reason: "Second package in a multi-package, multi-capability capability addition.",
				},
				{
					Path: "/baz",
					Add: map[string]string{
						"cap_net_raw,cap_net_admin,cap_net_bind_service": "+eip",
					},
					Reason: "Third package in a multi-package, multi-capability capability addition.",
				},
			},
			false,
		},
		{
			[]Capability{
				{
					Path: "/foo",
					Add: map[string]string{
						"cap_net_raw": "+ep",
					},
					Reason: "First package in a multi-package, multi-capability capability addition.",
				},
				{
					Path: "/bar",
					Add: map[string]string{
						"cap_setfcap":          "+ep",
						"cap_net_bind_service": "+ep",
					},
					Reason: "Tying to sneak an invalid capability into multiple paths.",
				},
				{
					Path: "/baz",
					Add: map[string]string{
						"cap_net_raw,cap_net_admin,cap_net_bind_service": "+eip",
					},
					Reason: "Third package in a multi-package, multi-capability capability addition.",
				},
			},
			true,
		},
		{
			[]Capability{
				{
					Path:   "/bar",
					Add:    map[string]string{"cap_sys_admin": "+ep"},
					Reason: "Needed for package baz",
				},
			},
			false,
		},
		{
			[]Capability{
				{
					Path:   "/bar",
					Add:    map[string]string{"cap_ipc_lock": "+ep"},
					Reason: "Needed for package baz",
				},
			},
			false,
		},
		{
			[]Capability{
				{
					Path:   "/bar",
					Add:    map[string]string{"cap_net_admin": "+ep"},
					Reason: "Needed for package baz",
				},
			},
			false,
		},
		{
			[]Capability{
				{
					Path:   "/bar",
					Add:    map[string]string{"cap_net_admin": "+ep"},
					Reason: "",
				},
			},
			true,
		},
		{
			[]Capability{
				{
					Path:   "/bar",
					Add:    map[string]string{"cap_setfcap": "+ep"},
					Reason: "I want to arbitrarily set capabilities",
				},
			},
			true,
		},
	}

	for _, test := range tests {
		err := validateCapabilities(test.setcap)
		if (err != nil) != test.err {
			t.Errorf("validateCapabilities(%v) returned error %v, expected error: %v", test.setcap, err, test.err)
		}
	}
}

// Mock resources to test setcap capabilities
type mockFS struct {
	xattrs map[string]map[string][]byte
}

func newMockFS() *mockFS {
	return &mockFS{
		xattrs: make(map[string]map[string][]byte),
	}
}

func (fs *mockFS) SetXattr(path, attr string, value []byte) error {
	if _, ok := fs.xattrs[path]; !ok {
		fs.xattrs[path] = make(map[string][]byte)
	}
	fs.xattrs[path][attr] = value
	return nil
}

func (fs *mockFS) GetXattr(path, attr string) ([]byte, error) {
	if attrs, ok := fs.xattrs[path]; ok {
		if value, ok := attrs[attr]; ok {
			return value, nil
		}
	}
	return nil, os.ErrNotExist
}

func TestSetCapability(t *testing.T) {
	type Config struct {
		Package struct {
			SetCap []Capability
		}
	}

	type Builder struct {
		Configuration  Config
		WorkspaceDirFS *mockFS
	}

	testCases := []struct {
		name          string
		caps          []Capability
		expectedAttrs map[string]map[string][]byte
	}{
		{
			name: "Basic capability +ep",
			caps: []Capability{
				{
					Path: "/usr/bin/fping",
					Add: map[string]string{
						"cap_net_raw": "+ep",
					},
					Reason: "foo",
				},
			},
			expectedAttrs: map[string]map[string][]byte{
				"/usr/bin/fping": {
					"security.capability": nil,
				},
			},
		},
		{
			name: "Multiple capabilities",
			caps: []Capability{
				{
					Path: "/usr/bin/traceroute",
					Add: map[string]string{
						"cap_net_raw":   "+ep",
						"cap_net_admin": "+eip",
					},
					Reason: "foo",
				},
			},
			expectedAttrs: map[string]map[string][]byte{
				"/usr/bin/traceroute": {
					"security.capability": nil,
				},
			},
		},
		{
			name: "Multiple paths",
			caps: []Capability{
				{
					Path: "/bin/ping",
					Add: map[string]string{
						"cap_net_raw": "+ep",
					},
					Reason: "foo",
				},
				{
					Path: "/usr/bin/traceroute",
					Add: map[string]string{
						"cap_net_admin": "+eip",
					},
					Reason: "foo",
				},
			},
			expectedAttrs: map[string]map[string][]byte{
				"/bin/ping": {
					"security.capability": nil,
				},
				"/usr/bin/traceroute": {
					"security.capability": nil,
				},
			},
		},
		{
			name: "Single-line capabilities with same flags",
			caps: []Capability{
				{
					Path: "/bin/custom-tool",
					Add: map[string]string{
						"cap_net_raw,cap_net_admin": "+ep",
					},
					Reason: "foo",
				},
			},
			expectedAttrs: map[string]map[string][]byte{
				"/bin/custom-tool": {
					"security.capability": nil,
				},
			},
		},
		{
			name: "Multiple comma-separated capabilities with different flags",
			caps: []Capability{
				{
					Path: "/usr/bin/privileged-tool",
					Add: map[string]string{
						"cap_net_raw,cap_net_admin,cap_net_bind_service": "+eip",
						"cap_sys_admin": "+p",
					},
					Reason: "foo",
				},
			},
			expectedAttrs: map[string]map[string][]byte{
				"/usr/bin/privileged-tool": {
					"security.capability": nil,
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b := &Builder{
				WorkspaceDirFS: newMockFS(),
			}
			b.Configuration.Package.SetCap = tc.caps

			caps, err := ParseCapabilities(b.Configuration.Package.SetCap)
			if err != nil {
				t.Fatalf("Failed to collect capabilities: %v", err)
			}

			expectedAttrs := make(map[string][]byte)
			for path, c := range caps {
				encoded := EncodeCapability(c.Effective, c.Permitted, c.Inheritable)
				expectedAttrs[path] = encoded

				if err := b.WorkspaceDirFS.SetXattr(path, "security.capability", encoded); err != nil {
					t.Fatalf("failed to set xattr for %s: %v", path, err)
				}
			}

			for path, expected := range expectedAttrs {
				data, err := b.WorkspaceDirFS.GetXattr(path, "security.capability")
				if err != nil {
					t.Errorf("Failed to get xattr %s: %v", path, err)
					continue
				}

				if !bytes.Equal(data, expected) {
					t.Errorf("Mismatched xattr for %s:\ngot:  %x\nwant: %x", path, data, expected)
				}

				if len(data) < 24 {
					t.Errorf("Capability data too short for %s: got %d bytes", path, len(data))
					continue
				}

				magic := binary.LittleEndian.Uint32(data[0:4])
				revision := magic & 0xFF000000
				flags := magic & 0x000000FF

				if revision != 0x03000000 {
					t.Errorf("Invalid revision: %x", revision)
				}

				permitted := binary.LittleEndian.Uint32(data[4:8])
				inheritable := binary.LittleEndian.Uint32(data[8:12])
				rootid := binary.LittleEndian.Uint32(data[20:24])

				if rootid != 0 {
					t.Errorf("Unexpected rootid: %d", rootid)
				}

				effective := flags & 0x01

				for _, capEntry := range tc.caps {
					if capEntry.Path != path {
						continue
					}
					for attr, flag := range capEntry.Add {
						for a := range strings.SplitSeq(attr, ",") {
							val := getCapabilityValue(a)
							e, p, i := parseCapability(flag)

							if e && effective != 1 {
								t.Errorf("Expected effective bit set for %s", path)
							}
							if p && (permitted&val != val) {
								t.Errorf("Expected permitted cap %s in %s", a, path)
							}
							if i && (inheritable&val != val) {
								t.Errorf("Expected inheritable cap %s in %s", a, path)
							}
						}
					}
				}
			}
		})
	}
}

func TestPackageURL(t *testing.T) {
	tests := []struct {
		name     string
		pkg      Package
		distro   string
		arch     string
		expected string
	}{
		{
			name: "basic package URL",
			pkg: Package{
				Name:    "test-package",
				Version: "1.0.0",
				Epoch:   0,
			},
			distro:   "alpine",
			arch:     "x86_64",
			expected: "pkg:apk/alpine/test-package@1.0.0-r0?arch=x86_64&distro=alpine",
		},
		{
			name: "package with epoch",
			pkg: Package{
				Name:    "test-package",
				Version: "2.1.3",
				Epoch:   5,
			},
			distro:   "wolfi",
			arch:     "aarch64",
			expected: "pkg:apk/wolfi/test-package@2.1.3-r5?arch=aarch64&distro=wolfi",
		},
		{
			name: "package without architecture",
			pkg: Package{
				Name:    "test-package",
				Version: "1.0.0",
				Epoch:   0,
			},
			distro:   "alpine",
			arch:     "",
			expected: "pkg:apk/alpine/test-package@1.0.0-r0?distro=alpine",
		},
		{
			name: "package with complex version",
			pkg: Package{
				Name:    "complex-package",
				Version: "1.2.3-alpha.1",
				Epoch:   10,
			},
			distro:   "chainguard",
			arch:     "x86_64",
			expected: "pkg:apk/chainguard/complex-package@1.2.3-alpha.1-r10?arch=x86_64&distro=chainguard",
		},
		{
			name: "package with special characters in name",
			pkg: Package{
				Name:    "lib-test_package.so",
				Version: "0.1.0",
				Epoch:   1,
			},
			distro:   "alpine",
			arch:     "arm64",
			expected: "pkg:apk/alpine/lib-test_package.so@0.1.0-r1?arch=arm64&distro=alpine",
		},
		{
			name: "package with unknown distro",
			pkg: Package{
				Name:    "lib-test_package.so",
				Version: "0.1.0",
				Epoch:   1,
			},
			distro:   "unknown",
			arch:     "arm64",
			expected: "pkg:apk/unknown/lib-test_package.so@0.1.0-r1?arch=arm64",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			packageURL := tt.pkg.PackageURL(tt.distro, tt.arch)
			require.NotNil(t, packageURL)

			actualURL := packageURL.String()
			require.Equal(t, tt.expected, actualURL, "PackageURL string representation should match expected format")

			// Verify the PackageURL can be parsed back
			parsed, err := purl.FromString(actualURL)
			require.NoError(t, err, "Generated PackageURL should be parseable")

			// Verify components
			require.Equal(t, purlTypeAPK, parsed.Type)
			require.Equal(t, tt.distro, parsed.Namespace)
			require.Equal(t, tt.pkg.Name, parsed.Name)
			require.Equal(t, tt.pkg.FullVersion(), parsed.Version)
		})
	}
}

func TestTestResources(t *testing.T) {
	ctx := slogtest.Context(t)

	tests := []struct {
		name                string
		yaml                string
		expectResources     *Resources
		expectTestResources *Resources
		expectParseError    bool
	}{
		{
			name: "both resources and test-resources specified",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
  resources:
    cpu: "8"
    memory: 16Gi
    disk: 100Gi
  test-resources:
    cpu: "4"
    memory: 8Gi
    disk: 50Gi
`,
			expectResources: &Resources{
				CPU:    "8",
				Memory: "16Gi",
				Disk:   "100Gi",
			},
			expectTestResources: &Resources{
				CPU:    "4",
				Memory: "8Gi",
				Disk:   "50Gi",
			},
			expectParseError: false,
		},
		{
			name: "only test-resources specified",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
  test-resources:
    cpu: "4"
    memory: 8Gi
`,
			expectResources: &Resources{
				CPU:    "",
				Memory: "",
			},
			expectTestResources: &Resources{
				CPU:    "4",
				Memory: "8Gi",
			},
			expectParseError: false,
		},
		{
			name: "only resources specified (backward compatible)",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
  resources:
    cpu: "4"
    memory: 8Gi
`,
			expectResources: &Resources{
				CPU:    "4",
				Memory: "8Gi",
			},
			expectTestResources: nil,
			expectParseError:    false,
		},
		{
			name: "neither resources nor test-resources specified",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
`,
			expectResources: &Resources{
				CPU:    "",
				Memory: "",
			},
			expectTestResources: nil,
			expectParseError:    false,
		},
		{
			name: "test-resources needs more resources than build",
			yaml: `
package:
  name: ml-pkg
  version: 2.0.0
  epoch: 0
  resources:
    cpu: "2"
    memory: 4Gi
  test-resources:
    cpu: "32"
    memory: 128Gi
    disk: 500Gi
`,
			expectResources: &Resources{
				CPU:    "2",
				Memory: "4Gi",
			},
			expectTestResources: &Resources{
				CPU:    "32",
				Memory: "128Gi",
				Disk:   "500Gi",
			},
			expectParseError: false,
		},
		{
			name: "cpumodel in test-resources",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
  test-resources:
    cpu: "4"
    cpumodel: "intel-xeon"
    memory: 8Gi
`,
			expectResources: &Resources{
				CPU:    "",
				Memory: "",
			},
			expectTestResources: &Resources{
				CPU:      "4",
				CPUModel: "intel-xeon",
				Memory:   "8Gi",
			},
			expectParseError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := filepath.Join(t.TempDir(), "melange-test-resources-"+tt.name)
			if err := os.WriteFile(fp, []byte(tt.yaml), 0o644); err != nil {
				t.Fatal(err)
			}

			cfg, err := ParseConfiguration(ctx, fp)
			if tt.expectParseError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)

			if tt.expectResources != nil {
				require.NotNil(t, cfg.Package.Resources)
				require.Equal(t, tt.expectResources.CPU, cfg.Package.Resources.CPU)
				require.Equal(t, tt.expectResources.Memory, cfg.Package.Resources.Memory)
				require.Equal(t, tt.expectResources.Disk, cfg.Package.Resources.Disk)
				require.Equal(t, tt.expectResources.CPUModel, cfg.Package.Resources.CPUModel)
			} else {
				require.Nil(t, cfg.Package.Resources)
			}

			if tt.expectTestResources != nil {
				require.NotNil(t, cfg.Package.TestResources)
				require.Equal(t, tt.expectTestResources.CPU, cfg.Package.TestResources.CPU)
				require.Equal(t, tt.expectTestResources.Memory, cfg.Package.TestResources.Memory)
				require.Equal(t, tt.expectTestResources.Disk, cfg.Package.TestResources.Disk)
				require.Equal(t, tt.expectTestResources.CPUModel, cfg.Package.TestResources.CPUModel)
			} else {
				require.Nil(t, cfg.Package.TestResources)
			}
		})
	}
}

func TestTestResourcesEdgeCases(t *testing.T) {
	ctx := slogtest.Context(t)

	tests := []struct {
		name             string
		yaml             string
		expectParseError bool
		checkFunc        func(*testing.T, *Configuration)
	}{
		{
			name: "empty test-resources object",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
  test-resources: {}
`,
			expectParseError: false,
			checkFunc: func(t *testing.T, cfg *Configuration) {
				require.NotNil(t, cfg.Package.TestResources)
				require.Empty(t, cfg.Package.TestResources.CPU)
				require.Empty(t, cfg.Package.TestResources.Memory)
			},
		},
		{
			name: "malformed yaml - invalid indentation",
			yaml: `
package:
  name: test-pkg
version: 1.0.0
  epoch: 0
`,
			expectParseError: true,
		},
		{
			name: "test-resources with all fields specified",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
  test-resources:
    cpu: "16"
    cpumodel: "intel-xeon-platinum"
    memory: "256Gi"
    disk: "2Ti"
`,
			expectParseError: false,
			checkFunc: func(t *testing.T, cfg *Configuration) {
				require.NotNil(t, cfg.Package.TestResources)
				require.Equal(t, "16", cfg.Package.TestResources.CPU)
				require.Equal(t, "intel-xeon-platinum", cfg.Package.TestResources.CPUModel)
				require.Equal(t, "256Gi", cfg.Package.TestResources.Memory)
				require.Equal(t, "2Ti", cfg.Package.TestResources.Disk)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := filepath.Join(t.TempDir(), "melange-test-resources-edge-"+tt.name)
			if err := os.WriteFile(fp, []byte(tt.yaml), 0o644); err != nil {
				t.Fatal(err)
			}

			cfg, err := ParseConfiguration(ctx, fp)
			if tt.expectParseError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			if tt.checkFunc != nil {
				tt.checkFunc(t, cfg)
			}
		})
	}
}

func TestNormalizeLicenseID(t *testing.T) {
	tests := []struct {
		name     string
		license  string
		expected string
	}{
		{
			name:     "valid SPDX license MIT",
			license:  "MIT",
			expected: "MIT",
		},
		{
			name:     "valid SPDX license Apache-2.0",
			license:  "Apache-2.0",
			expected: "Apache-2.0",
		},
		{
			name:     "valid SPDX license GPL-3.0-only",
			license:  "GPL-3.0-only",
			expected: "GPL-3.0-only",
		},
		{
			name:     "invalid SPDX license - custom",
			license:  "MyCustomLicense",
			expected: "LicenseRef-MyCustomLicense",
		},
		{
			name:     "invalid SPDX license - with spaces",
			license:  "My Custom License",
			expected: "LicenseRef-My-Custom-License",
		},
		{
			name:     "invalid SPDX license - GPL typo",
			license:  "GPL",
			expected: "LicenseRef-GPL",
		},
		{
			name:     "empty license",
			license:  "",
			expected: "",
		},
		{
			name:     "invalid license with special chars",
			license:  "Custom@License!v2",
			expected: "LicenseRef-CustomLicensev2",
		},
		{
			name:     "PROPRIETARY license",
			license:  "PROPRIETARY",
			expected: "LicenseRef-PROPRIETARY",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := normalizeLicenseID(tt.license)
			if diff := cmp.Diff(tt.expected, result); diff != "" {
				t.Errorf("normalizeLicenseID() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestToLicenseRef(t *testing.T) {
	tests := []struct {
		name     string
		license  string
		expected string
	}{
		{
			name:     "simple name",
			license:  "CustomLicense",
			expected: "LicenseRef-CustomLicense",
		},
		{
			name:     "name with spaces",
			license:  "Custom License v2",
			expected: "LicenseRef-Custom-License-v2",
		},
		{
			name:     "name with underscores",
			license:  "Custom_License_v2",
			expected: "LicenseRef-Custom-License-v2",
		},
		{
			name:     "name with dots and hyphens",
			license:  "Custom-License.v2",
			expected: "LicenseRef-Custom-License.v2",
		},
		{
			name:     "name with special chars",
			license:  "License@#$%^&*()",
			expected: "LicenseRef-License",
		},
		{
			name:     "only special chars - uses hash",
			license:  "@#$%^&*()",
			expected: "LicenseRef-a821cf5c9ba958c4", // SHA256 hash prefix
		},
		{
			name:     "numbers only",
			license:  "12345",
			expected: "LicenseRef-12345",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := toLicenseRef(tt.license)
			if diff := cmp.Diff(tt.expected, result); diff != "" {
				t.Errorf("toLicenseRef() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestIsValidSPDXLicense(t *testing.T) {
	tests := []struct {
		name     string
		license  string
		expected bool
	}{
		{
			name:     "valid MIT",
			license:  "MIT",
			expected: true,
		},
		{
			name:     "valid Apache-2.0",
			license:  "Apache-2.0",
			expected: true,
		},
		{
			name:     "valid GPL-3.0-or-later",
			license:  "GPL-3.0-or-later",
			expected: true,
		},
		{
			name:     "valid BSD-3-Clause",
			license:  "BSD-3-Clause",
			expected: true,
		},
		{
			name:     "invalid - custom license",
			license:  "MyLicense",
			expected: false,
		},
		{
			name:     "invalid - GPL without version",
			license:  "GPL",
			expected: false,
		},
		{
			name:     "empty string",
			license:  "",
			expected: false,
		},
		{
			name:     "valid SPDX expression",
			license:  "MIT AND Apache-2.0",
			expected: true,
		},
		{
			name:     "invalid - PROPRIETARY",
			license:  "PROPRIETARY",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isValidSPDXLicense(tt.license)
			if result != tt.expected {
				t.Errorf("isValidSPDXLicense(%q) = %v, want %v", tt.license, result, tt.expected)
			}
		})
	}
}

func TestLicenseExpressionWithValidation(t *testing.T) {
	tests := []struct {
		name      string
		copyright []Copyright
		expected  string
	}{
		{
			name:      "nil copyright",
			copyright: nil,
			expected:  "",
		},
		{
			name:      "empty copyright",
			copyright: []Copyright{},
			expected:  "",
		},
		{
			name: "single valid license",
			copyright: []Copyright{
				{License: "MIT"},
			},
			expected: "MIT",
		},
		{
			name: "multiple valid licenses",
			copyright: []Copyright{
				{License: "MIT"},
				{License: "Apache-2.0"},
			},
			expected: "MIT AND Apache-2.0",
		},
		{
			name: "single invalid license",
			copyright: []Copyright{
				{License: "CustomLicense"},
			},
			expected: "LicenseRef-CustomLicense",
		},
		{
			name: "mixed valid and invalid licenses",
			copyright: []Copyright{
				{License: "MIT"},
				{License: "CustomLicense"},
				{License: "Apache-2.0"},
			},
			expected: "MIT AND LicenseRef-CustomLicense AND Apache-2.0",
		},
		{
			name: "invalid license with spaces",
			copyright: []Copyright{
				{License: "My Custom License"},
			},
			expected: "LicenseRef-My-Custom-License",
		},
		{
			name: "PROPRIETARY license",
			copyright: []Copyright{
				{License: "PROPRIETARY"},
			},
			expected: "LicenseRef-PROPRIETARY",
		},
		{
			name: "mixed with PROPRIETARY",
			copyright: []Copyright{
				{License: "MIT"},
				{License: "PROPRIETARY"},
			},
			expected: "MIT AND LicenseRef-PROPRIETARY",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkg := Package{
				Copyright: tt.copyright,
			}
			result := pkg.LicenseExpression()
			if diff := cmp.Diff(tt.expected, result); diff != "" {
				t.Errorf("LicenseExpression() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestDefaultEnvironmentVariables(t *testing.T) {
	ctx := slogtest.Context(t)

	tests := []struct {
		name          string
		yaml          string
		expectedEnv   map[string]string
		unexpectedEnv []string
	}{
		{
			name: "defaults are set when no environment specified",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
`,
			expectedEnv: map[string]string{
				"HOME":               "/home/build",
				"GOPATH":             "/home/build/.cache/go",
				"GOMODCACHE":         "/var/cache/melange/gomodcache",
				"UV_CACHE_DIR":       "/var/cache/melange/uv",
				"PIP_CACHE_DIR":      "/var/cache/melange/pip",
				"COMPOSER_CACHE_DIR": "/var/cache/melange/composer",
				"npm_config_cache":   "/var/cache/melange/npm",
			},
		},
		{
			name: "UV_CACHE_DIR can be overridden",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
environment:
  environment:
    UV_CACHE_DIR: '/custom/uv/cache'
`,
			expectedEnv: map[string]string{
				"HOME":               "/home/build",
				"GOPATH":             "/home/build/.cache/go",
				"GOMODCACHE":         "/var/cache/melange/gomodcache",
				"UV_CACHE_DIR":       "/custom/uv/cache",
				"PIP_CACHE_DIR":      "/var/cache/melange/pip",
				"COMPOSER_CACHE_DIR": "/var/cache/melange/composer",
				"npm_config_cache":   "/var/cache/melange/npm",
			},
		},
		{
			name: "all cache env vars can be overridden",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
environment:
  environment:
    HOME: '/custom/home'
    GOPATH: '/custom/gopath'
    GOMODCACHE: '/custom/gomodcache'
    UV_CACHE_DIR: '/custom/uv'
    PIP_CACHE_DIR: '/custom/pip'
    COMPOSER_CACHE_DIR: '/custom/composer'
    npm_config_cache: '/custom/npm'
`,
			expectedEnv: map[string]string{
				"HOME":               "/custom/home",
				"GOPATH":             "/custom/gopath",
				"GOMODCACHE":         "/custom/gomodcache",
				"UV_CACHE_DIR":       "/custom/uv",
				"PIP_CACHE_DIR":      "/custom/pip",
				"COMPOSER_CACHE_DIR": "/custom/composer",
				"npm_config_cache":   "/custom/npm",
			},
		},
		{
			name: "additional env vars do not affect defaults",
			yaml: `
package:
  name: test-pkg
  version: 1.0.0
  epoch: 0
environment:
  environment:
    MY_CUSTOM_VAR: 'custom_value'
`,
			expectedEnv: map[string]string{
				"HOME":               "/home/build",
				"GOPATH":             "/home/build/.cache/go",
				"GOMODCACHE":         "/var/cache/melange/gomodcache",
				"UV_CACHE_DIR":       "/var/cache/melange/uv",
				"PIP_CACHE_DIR":      "/var/cache/melange/pip",
				"COMPOSER_CACHE_DIR": "/var/cache/melange/composer",
				"npm_config_cache":   "/var/cache/melange/npm",
				"MY_CUSTOM_VAR":      "custom_value",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := filepath.Join(t.TempDir(), "test-config.yaml")
			if err := os.WriteFile(fp, []byte(tt.yaml), 0o644); err != nil {
				t.Fatal(err)
			}

			cfg, err := ParseConfiguration(ctx, fp)
			require.NoError(t, err)

			for key, expectedValue := range tt.expectedEnv {
				actualValue, exists := cfg.Environment.Environment[key]
				if !exists {
					t.Errorf("expected environment variable %q to be set", key)
					continue
				}
				require.Equal(t, expectedValue, actualValue, "environment variable %q mismatch", key)
			}

			for _, key := range tt.unexpectedEnv {
				if _, exists := cfg.Environment.Environment[key]; exists {
					t.Errorf("unexpected environment variable %q is set", key)
				}
			}
		})
	}
}

func TestLicensingInfosWithValidation(t *testing.T) {
	// Create a temp directory with a license file
	tmpDir := t.TempDir()
	licenseContent := "This is my custom license text"
	if err := os.WriteFile(filepath.Join(tmpDir, "LICENSE.custom"), []byte(licenseContent), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		copyright []Copyright
		expected  map[string]string
	}{
		{
			name:      "nil copyright",
			copyright: nil,
			expected:  map[string]string{},
		},
		{
			name:      "empty copyright",
			copyright: []Copyright{},
			expected:  map[string]string{},
		},
		{
			name: "valid SPDX license without license path - no entry",
			copyright: []Copyright{
				{License: "MIT"},
			},
			expected: map[string]string{},
		},
		{
			name: "invalid SPDX license without license path - has entry",
			copyright: []Copyright{
				{License: "CustomLicense"},
			},
			expected: map[string]string{
				"LicenseRef-CustomLicense": "Non-SPDX License: CustomLicense",
			},
		},
		{
			name: "invalid SPDX license with license path - uses file content",
			copyright: []Copyright{
				{License: "CustomLicense", LicensePath: "LICENSE.custom"},
			},
			expected: map[string]string{
				"LicenseRef-CustomLicense": licenseContent,
			},
		},
		{
			name: "valid SPDX license with license path - uses file content",
			copyright: []Copyright{
				{License: "MIT", LicensePath: "LICENSE.custom"},
			},
			expected: map[string]string{
				"MIT": licenseContent,
			},
		},
		{
			name: "mixed valid and invalid licenses",
			copyright: []Copyright{
				{License: "MIT"},
				{License: "CustomLicense"},
				{License: "Apache-2.0", LicensePath: "LICENSE.custom"},
			},
			expected: map[string]string{
				"LicenseRef-CustomLicense": "Non-SPDX License: CustomLicense",
				"Apache-2.0":               licenseContent,
			},
		},
		{
			name: "PROPRIETARY license without license path",
			copyright: []Copyright{
				{License: "PROPRIETARY"},
			},
			expected: map[string]string{
				"LicenseRef-PROPRIETARY": "Non-SPDX License: PROPRIETARY",
			},
		},
		{
			name: "PROPRIETARY license with license path",
			copyright: []Copyright{
				{License: "PROPRIETARY", LicensePath: "LICENSE.custom"},
			},
			expected: map[string]string{
				"LicenseRef-PROPRIETARY": licenseContent,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := slogtest.Context(t)
			pkg := Package{
				Copyright: tt.copyright,
			}
			result, err := pkg.LicensingInfos(ctx, tmpDir)
			if err != nil {
				t.Fatalf("LicensingInfos() error = %v", err)
			}
			if diff := cmp.Diff(tt.expected, result); diff != "" {
				t.Errorf("LicensingInfos() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestLicensingInfosPathTraversal tests that LicensingInfos properly validates
// license-path
func TestLicensingInfosPathTraversal(t *testing.T) {
	ctx := slogtest.Context(t)

	// Create a temporary directory structure simulating a workspace with files outside it
	tmpRoot := t.TempDir()
	workspaceDir := filepath.Join(tmpRoot, "workspace")
	require.NoError(t, os.MkdirAll(workspaceDir, 0o755))

	// Create a legitimate license file inside workspace
	legitimateLicense := "This is a legitimate license file"
	require.NoError(t, os.WriteFile(filepath.Join(workspaceDir, "LICENSE"), []byte(legitimateLicense), 0o644))

	// Create sensitive files
	sensitiveDir := filepath.Join(tmpRoot, "sensitive")
	require.NoError(t, os.MkdirAll(sensitiveDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(sensitiveDir, "secrets.txt"), []byte("SENSITIVE"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(tmpRoot, "credentials.env"), []byte("CREDS"), 0o644))

	tests := []struct {
		name        string
		copyright   []Copyright
		expectError bool
		description string
	}{
		{
			name: "legitimate relative path within workspace",
			copyright: []Copyright{
				{License: "MIT", LicensePath: "LICENSE"},
			},
			expectError: false,
			description: "A normal license file path should work",
		},
		{
			name: "simple parent directory traversal",
			copyright: []Copyright{
				{License: "CustomLicense", LicensePath: "../sensitive/secrets.txt"},
			},
			expectError: true,
			description: "Simple ../ should be blocked to prevent reading files outside workspace",
		},
		{
			name: "multiple parent directory traversal",
			copyright: []Copyright{
				{License: "CustomLicense", LicensePath: "../../credentials.env"},
			},
			expectError: true,
			description: "Multiple ../ levels should be blocked",
		},
		{
			name: "traversal with valid path prefix",
			copyright: []Copyright{
				{License: "CustomLicense", LicensePath: "subdir/../../sensitive/secrets.txt"},
			},
			expectError: true,
			description: "Paths that go up and then outside should be blocked",
		},
		{
			name: "absolute path",
			copyright: []Copyright{
				{License: "CustomLicense", LicensePath: "/etc/passwd"},
			},
			expectError: true,
			description: "Absolute paths should be rejected",
		},
		{
			name: "absolute path to sensitive file",
			copyright: []Copyright{
				{License: "CustomLicense", LicensePath: filepath.Join(sensitiveDir, "secrets.txt")},
			},
			expectError: true,
			description: "Absolute paths to any file should be rejected",
		},
		{
			name: "dot-dot in middle of path escaping",
			copyright: []Copyright{
				{License: "CustomLicense", LicensePath: "foo/../../../sensitive/secrets.txt"},
			},
			expectError: true,
			description: "Complex paths with .. that escape should be blocked",
		},
		{
			name: "relative path with ./ prefix",
			copyright: []Copyright{
				{License: "MIT", LicensePath: "./LICENSE"},
			},
			expectError: false,
			description: "Relative paths with ./ prefix within workspace should work",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkg := Package{
				Copyright: tt.copyright,
			}

			result, err := pkg.LicensingInfos(ctx, workspaceDir)

			if tt.expectError {
				require.Error(t, err, "Expected an error but got none for: %s", tt.description)
			} else {
				require.NoError(t, err, "Expected no error but got: %v for: %s", err, tt.description)

				// For successful cases, verify the content if a file was read
				if tt.copyright[0].LicensePath != "" {
					id := normalizeLicenseID(tt.copyright[0].License)
					content, exists := result[id]
					require.True(t, exists, "Expected license info to be present")
					require.Equal(t, legitimateLicense, content, "Content should match legitimate license")
				}
			}
		})
	}
}

// TestLicensingInfosMultipleLicenses tests that one malicious path fails the entire operation
func TestLicensingInfosMultipleLicenses(t *testing.T) {
	ctx := slogtest.Context(t)

	tmpRoot := t.TempDir()
	workspaceDir := filepath.Join(tmpRoot, "workspace")
	require.NoError(t, os.MkdirAll(workspaceDir, 0o755))

	goodLicense := "This is a good license"
	require.NoError(t, os.WriteFile(filepath.Join(workspaceDir, "LICENSE"), []byte(goodLicense), 0o644))

	// Create sensitive file outside workspace
	require.NoError(t, os.WriteFile(filepath.Join(tmpRoot, "secret"), []byte("SENSITIVE"), 0o644))

	t.Run("one bad path in multiple licenses should fail entire operation", func(t *testing.T) {
		pkg := Package{
			Copyright: []Copyright{
				{License: "MIT", LicensePath: "LICENSE"},
				{License: "Apache-2.0", LicensePath: "../../secret"},
				{License: "BSD-3-Clause", LicensePath: "LICENSE"},
			},
		}

		_, err := pkg.LicensingInfos(ctx, workspaceDir)
		require.Error(t, err, "Should fail when any license path is malicious")
	})

	t.Run("all good paths should succeed", func(t *testing.T) {
		pkg := Package{
			Copyright: []Copyright{
				{License: "MIT", LicensePath: "LICENSE"},
				{License: "Apache-2.0", LicensePath: "LICENSE"},
				{License: "BSD-3-Clause", LicensePath: ""},
			},
		}

		result, err := pkg.LicensingInfos(ctx, workspaceDir)
		require.NoError(t, err)
		require.Len(t, result, 2)
		require.Equal(t, goodLicense, result["MIT"])
		require.Equal(t, goodLicense, result["Apache-2.0"])
	})
}

// TestCopyrightVarSubstitution ensures that variable references in
// copyright[].license and copyright[].license-path are resolved during
// configuration parsing.
func TestCopyrightVarSubstitution(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(os.TempDir(), "melange-test-copyright-vars")
	if err := os.WriteFile(fp, []byte(`
package:
  name: copyright-vars
  version: 1.2.3
  epoch: 0
  description: test variable substitution in copyright fields
  copyright:
    - license: ${{vars.spdx-license}}
      license-path: licenses/${{package.name}}-${{package.version}}/LICENSE
    - license: LicenseRef-${{package.name}}
      license-path: ${{vars.license-dir}}/NOTICE
    - license: GPL-${{vars.short-version}}-only
      license-path: licenses/${{vars.short-version}}/COPYING

vars:
  spdx-license: Apache-2.0
  license-dir: share/doc

var-transforms:
  - from: ${{package.version}}
    match: ^(\d+)\.\d+\.\d+$
    replace: "$1.0"
    to: short-version
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfiguration(ctx, fp)
	if err != nil {
		t.Fatalf("failed to parse configuration: %s", err)
	}

	require.Len(t, cfg.Package.Copyright, 3)
	require.Equal(t, "Apache-2.0", cfg.Package.Copyright[0].License)
	require.Equal(t, "licenses/copyright-vars-1.2.3/LICENSE", cfg.Package.Copyright[0].LicensePath)
	require.Equal(t, "LicenseRef-copyright-vars", cfg.Package.Copyright[1].License)
	require.Equal(t, "share/doc/NOTICE", cfg.Package.Copyright[1].LicensePath)
	require.Equal(t, "GPL-1.0-only", cfg.Package.Copyright[2].License)
	require.Equal(t, "licenses/1.0/COPYING", cfg.Package.Copyright[2].LicensePath)
}

func TestLineNumbersInError(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(os.TempDir(), "melange-test-applySubstitutionsInProvides")
	if err := os.WriteFile(fp, []byte(`# line 1 is blank so that it's easier to read below
package:
  name: replacement-provides
  version: 0.0.1
  epoch: 7
  description: example using a replacement in provides

environment:
  # this is a typo for "contents"
  content:
    packages:
      - dep~${{package.version}}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := ParseConfiguration(ctx, fp)
	if err == nil {
		t.Fatal("wanted err, got nil")
	}

	// This is a bit brittle and will break if we change yaml parsers,
	// but what we use doesn't expose the line number in a structured way.
	require.Contains(t, err.Error(), "line 10")
}

func Test_finalizeSubstitution(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(t.TempDir(), "finalize.yaml")
	require.NoError(t, os.WriteFile(fp, []byte(`
package:
  name: test-finalize
  version: 1.2.3
  epoch: 0
  description: test finalize substitution

pipeline:
  - runs: echo build

finalize:
  - runs: echo ${{package.name}}-${{package.version}}
`), 0o644))

	cfg, err := ParseConfiguration(ctx, fp)
	require.NoError(t, err)
	require.Len(t, cfg.Finalize, 1)
	require.Equal(t, "echo test-finalize-1.2.3", cfg.Finalize[0].Runs)
}

func Test_finalizePropagation(t *testing.T) {
	ctx := slogtest.Context(t)

	fp := filepath.Join(t.TempDir(), "finalize.yaml")
	require.NoError(t, os.WriteFile(fp, []byte(`
package:
  name: test-finalize-propagate
  version: 0.0.1
  epoch: 0
  description: finalize child pipelines inherit parent settings

finalize:
  - working-directory: /tmp
    environment:
      foo: FOO
      bar: BAR
    pipeline:
      - environment:
          foo: BAR
          baz: BAZ
`), 0o644))

	cfg, err := ParseConfiguration(ctx, fp)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"foo": "FOO", "bar": "BAR"}, cfg.Finalize[0].Environment)
	child := cfg.Finalize[0].Pipeline[0]
	require.Equal(t, map[string]string{"foo": "BAR", "bar": "BAR", "baz": "BAZ"}, child.Environment)
	require.Equal(t, "/tmp", child.WorkDir)
}

func Test_finalizeValidation(t *testing.T) {
	ctx := slogtest.Context(t)

	for name, step := range map[string]string{
		"uses and runs":    "uses: fetch\n    runs: echo hi",
		"with without use": "with:\n      a: b",
		"nested uses/runs": "pipeline:\n      - uses: fetch\n        runs: echo hi",
	} {
		t.Run(name, func(t *testing.T) {
			fp := filepath.Join(t.TempDir(), "finalize.yaml")
			require.NoError(t, os.WriteFile(fp, []byte(`
package:
  name: test-finalize-validate
  version: 0.0.1
  epoch: 0
  description: invalid finalize steps are rejected

finalize:
  - `+step+"\n"), 0o644))

			_, err := ParseConfiguration(ctx, fp)
			require.Error(t, err)
			var invalid ErrInvalidConfiguration
			require.ErrorAs(t, err, &invalid)
		})
	}
}
