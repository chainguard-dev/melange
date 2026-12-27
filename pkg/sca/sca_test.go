// Copyright 2024 Chainguard, Inc.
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

//go:generate go run ./../../ build --generate-index=false --out-dir=./testdata/generated ./testdata/nvidia-driver.yaml --arch=x86_64
//go:generate go run ./../../ build --generate-index=false --out-dir=./testdata/generated ./testdata/ld-so-conf-d-test.yaml --arch=x86_64
//go:generate go run ./../../ build --generate-index=false --out-dir=./testdata/generated ./testdata/shbang-test.yaml --arch=x86_64
//go:generate go run ./../../ build --generate-index=false --source-dir=./testdata/go-pqc-bin/ --out-dir=./testdata/generated ./testdata/go-pqc-bin/go-pqc-bin.yaml --arch=x86_64 --git-commit 0000000000000000000000000000000000000000
//go:generate curl -s -o ./testdata/py3-seaborn.yaml https://raw.githubusercontent.com/wolfi-dev/os/7a39ac1d0603a3561790ea2201dd8ad7c2b7e51e/py3-seaborn.yaml
//go:generate curl -s -o ./testdata/systemd.yaml https://raw.githubusercontent.com/wolfi-dev/os/7a39ac1d0603a3561790ea2201dd8ad7c2b7e51e/systemd.yaml

package sca

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	"go/version"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"chainguard.dev/apko/pkg/apk/apk"
	"chainguard.dev/apko/pkg/apk/expandapk"
	apkofs "chainguard.dev/apko/pkg/apk/fs"
	"github.com/chainguard-dev/clog/slogtest"
	"github.com/google/go-cmp/cmp"
	"gopkg.in/ini.v1"

	"chainguard.dev/melange/pkg/config"
)

type testHandle struct {
	pkg apk.Package
	exp *expandapk.APKExpanded
	cfg *config.Configuration
}

func (th *testHandle) PackageName() string {
	return th.pkg.Name
}

func (th *testHandle) Version() string {
	return th.pkg.Version
}

func (th *testHandle) RelativeNames() []string {
	// TODO: Support subpackages?
	return []string{th.pkg.Name}
}

func (th *testHandle) FilesystemForRelative(pkgName string) (SCAFS, error) {
	if pkgName != th.PackageName() {
		return nil, fmt.Errorf("TODO: implement FilesystemForRelative, %q != %q", pkgName, th.PackageName())
	}

	return th.exp.TarFS, nil
}

func (th *testHandle) Filesystem() (SCAFS, error) {
	return th.exp.TarFS, nil
}

func (th *testHandle) Options() config.PackageOption {
	if th.cfg.Package.Options == nil {
		return config.PackageOption{}
	}
	return *th.cfg.Package.Options
}

func (th *testHandle) BaseDependencies() config.Dependencies {
	return th.cfg.Package.Dependencies
}

func (th *testHandle) InstalledPackages() map[string]string {
	return map[string]string{}
}

func (th *testHandle) PkgResolver() *apk.PkgResolver {
	return nil
}

// TODO: Loose coupling.
func handleFromApk(ctx context.Context, t *testing.T, apkfile, melangefile string) *testHandle {
	t.Helper()
	var file io.Reader
	if strings.HasPrefix(apkfile, "https://") {
		resp, err := http.Get(apkfile)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		file = resp.Body
	} else {
		var err error
		file, err = os.Open(filepath.Join("testdata", apkfile))
		if err != nil {
			t.Fatal(err)
		}
	}

	exp, err := expandapk.ExpandApk(ctx, file, "")
	if err != nil {
		t.Fatal(err)
	}

	// Get the package name
	info, err := exp.ControlFS.Open(".PKGINFO")
	if err != nil {
		t.Fatal(err)
	}
	defer info.Close()

	cfg, err := ini.ShadowLoad(info)
	if err != nil {
		t.Fatal(err)
	}

	var pkg apk.Package
	if err = cfg.MapTo(&pkg); err != nil {
		t.Fatal(err)
	}
	pkg.BuildTime = time.Unix(pkg.BuildDate, 0).UTC()
	pkg.InstalledSize = pkg.Size
	pkg.Size = uint64(exp.Size)
	pkg.Checksum = exp.ControlHash

	pkgcfg, err := config.ParseConfiguration(ctx, filepath.Join("testdata", melangefile))
	if err != nil {
		t.Fatal(err)
	}

	return &testHandle{
		pkg: pkg,
		exp: exp,
		cfg: pkgcfg,
	}
}

func TestExecableSharedObjects(t *testing.T) {
	ctx := slogtest.Context(t)
	th := handleFromApk(ctx, t, "libcap-2.69-r0.apk", "libcap.yaml")
	defer th.exp.Close()

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{
		Runtime: []string{
			"so:ld-linux-aarch64.so.1",
			"so:libc.so.6",
			"so:libcap.so.2",
			"so:libpsx.so.2",
		},
		Provides: []string{
			"so-ver:libcap.so.2=2.69-r0",
			"so-ver:libpsx.so.2=2.69-r0",
			"so:libcap.so.2=2",
			"so:libpsx.so.2=2",
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

func TestVendoredPkgConfig(t *testing.T) {
	ctx := slogtest.Context(t)
	// Generated by:
	// curl -L https://packages.wolfi.dev/os/aarch64/neon-4604-r0.apk > neon.apk
	// tardegrade <neon.apk echo $(tar -tf neon.apk| head -n 2) $(tar -tf neon.apk | grep pkgconfig) usr/libexec/neon/v14/lib/libecpg_compat.so.3.14 > neon-4604-r0.apk
	th := handleFromApk(ctx, t, "neon-4604-r0.apk", "neon.yaml")
	defer th.exp.Close()

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{
		Runtime: []string{
			// We only include libecpg_compat.so.3 to test that "libexec" isn't treated as a library directory.
			// These are dependencies of libecpg_compat.so.3, but if we had the whole neon APK it would look different.
			"so:ld-linux-aarch64.so.1",
			"so:libc.so.6",
			"so:libecpg.so.6",
			"so:libpgtypes.so.3",
			"so:libpq.so.5",
		},
		Vendored: []string{
			"pc:libecpg=4604-r0",
			"pc:libecpg_compat=4604-r0",
			"pc:libpgtypes=4604-r0",
			"pc:libpq=4604-r0",
			"so-ver:libecpg_compat.so.3=4604-r0",
			"so:libecpg_compat.so.3=3",
		},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

func TestPerlSca(t *testing.T) {
	ctx := slogtest.Context(t)
	// Generated by:
	// wget https://packages.wolfi.dev/os/x86_64/perl-json-4.11-r0.apk
	th := handleFromApk(ctx, t, "perl-json-4.11-r0.apk", "perl-json.yaml")
	defer th.exp.Close()

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{Runtime: []string{"perl~5"}}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

type perlMemHandle struct {
	testHandle
	fsys SCAFS
}

func (h *perlMemHandle) FilesystemForRelative(string) (SCAFS, error) { return h.fsys, nil }
func (h *perlMemHandle) Filesystem() (SCAFS, error)                  { return h.fsys, nil }

func TestPerlScaNonUsrMerge(t *testing.T) {
	ctx := slogtest.Context(t)

	mfs := apkofs.NewMemFS()
	if err := mfs.MkdirAll("lib/perl5/vendor_perl", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := mfs.WriteFile("lib/perl5/vendor_perl/JSON.pm", []byte("package JSON;\n1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := config.Dependencies{}
	if err := Analyze(ctx, &perlMemHandle{testHandle{cfg: &config.Configuration{}}, mfs}, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{Runtime: []string{"perl~5"}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

func TestRubySca(t *testing.T) {
	ctx := slogtest.Context(t)
	// Generated by:
	// wget https://packages.wolfi.dev/os/x86_64/ruby3.2-base64-0.2.0-r2.apk
	th := handleFromApk(ctx, t, "ruby3.2-base64-0.2.0-r2.apk", "ruby3.2-base64.yaml")
	defer th.exp.Close()

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{Runtime: []string{"ruby-3.2"}}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

func TestDocSca(t *testing.T) {
	ctx := slogtest.Context(t)
	// Generated by:
	// wget https://packages.wolfi.dev/os/x86_64/bash-doc-5.2.37-r2.apk
	th := handleFromApk(ctx, t, "bash-doc-5.2.37-r2.apk", "bash.yaml")
	defer th.exp.Close()

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{Runtime: []string{"man-db", "texinfo"}}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

func TestUnstableSonames(t *testing.T) {
	ctx := slogtest.Context(t)
	// Generated by:
	// curl -L https://packages.wolfi.dev/os/aarch64/aws-c-s3-0.4.9-r0.apk > aws.apk
	// tardegrade <aws.apk echo $(tar -tf aws.apk| head -n 6) > aws-c-s3-0.4.9-r0.apk
	th := handleFromApk(ctx, t, "aws-c-s3-0.4.9-r0.apk", "aws-c-s3.yaml")
	defer th.exp.Close()

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{
		Runtime: []string{
			"so:ld-linux-aarch64.so.1",
			"so:libaws-c-auth.so.1.0.0",
			"so:libaws-c-cal.so.1.0.0",
			"so:libaws-c-common.so.1",
			"so:libaws-c-http.so.1.0.0",
			"so:libaws-c-io.so.1.0.0",
			"so:libaws-c-s3.so.0unstable",
			"so:libaws-checksums.so.1.0.0",
			"so:libc.so.6",
		},
		Provides: []string{
			"so-ver:libaws-c-s3.so.0unstable=0.4.9-r0",
			"so:libaws-c-s3.so.0unstable=0",
		},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

func TestNvidiaLibrarySca(t *testing.T) {
	ctx := slogtest.Context(t)
	th := handleFromApk(ctx, t, "generated/x86_64/nvidia-driver-590.48.01-r0.apk", "nvidia-driver.yaml")
	defer th.exp.Close()

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{
		Runtime: []string{
			"so:libc.so.6",
			"so:libdl.so.2",
			"so:libm.so.6",
			"so:libpthread.so.0",
			"so:librt.so.1",
		},
		Provides: nil,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

func TestGoMsftSca(t *testing.T) {
	ctx := slogtest.Context(t)
	th := handleFromApk(ctx, t, "generated/x86_64/go-msft-bin-0.0.1-r0.apk", "go-fips-bin/go-msft-bin.yaml")
	defer th.exp.Close()

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{
		Runtime: []string{
			"NIST-CMVP-5247",
			"NIST-ESV-318",
			"openssl-config-fipshardened",
			"so:ld-linux-x86-64.so.2",
			"so:libc.so.6",
			"so:libcrypto.so.4",
			"so:libdl.so.2",
			"so:libpthread.so.0",
		},
		Provides: []string{
			"cmd:go-fips-bin=0.0.1-r0",
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

func TestGoGeomysSca124(t *testing.T) {
	ctx := slogtest.Context(t)
	th := handleFromApk(ctx, t, "generated/x86_64/go-geomys-bin-1.24-0.0.1-r0.apk", "go-fips-bin/go-geomys-bin-1.24.yaml")
	defer th.exp.Close()

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{
		Runtime: []string{
			"NIST-CMVP-5247",
			"NIST-ESV-318",
		},
		Provides: []string{
			"cmd:go-fips-bin=0.0.1-r0",
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

func TestGoGeomysSca126(t *testing.T) {
	ctx := slogtest.Context(t)
	th := handleFromApk(ctx, t, "generated/x86_64/go-geomys-bin-1.26-0.0.1-r0.apk", "go-fips-bin/go-geomys-bin-1.26.yaml")
	defer th.exp.Close()

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}

	want := config.Dependencies{
		Runtime: []string{
			"NIST-CMVP-5581",
			"NIST-ESV-318",
		},
		Provides: []string{
			"cmd:go-fips-bin=0.0.1-r0",
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

// TestGoPQCSca analyzes binaries built by wolfi's non-FIPS go-1.27.
func TestGoPQCSca(t *testing.T) {
	for _, tc := range []struct {
		apk  string
		want config.Dependencies
	}{{
		// a TLS client
		apk: "go-pqc-bin-0.0.1-r0.apk",
		want: config.Dependencies{
			Runtime: []string{
				"PQC-DRAFT-IETF-TLS-MLDSA",
				"PQC-DRAFT-IETF-TLS-MLKEM",
				"PQC-MLDSA",
				"PQC-MLKEM",
				"PQC-RFC-10024",
			},
			Provides: []string{
				"cmd:go-pqc-client=0.0.1-r0",
			},
		},
	}, {
		// imports crypto/tls and crypto/hpke through net/http, but connects
		// to nothing
		apk: "go-pqc-bin-unused-0.0.1-r0.apk",
		want: config.Dependencies{
			Provides: []string{
				"cmd:go-pqc-unused=0.0.1-r0",
			},
		},
	}, {
		// crypto/mlkem without TLS
		apk: "go-pqc-bin-mlkem-0.0.1-r0.apk",
		want: config.Dependencies{
			Runtime: []string{
				"PQC-MLKEM",
			},
			Provides: []string{
				"cmd:go-pqc-mlkem=0.0.1-r0",
			},
		},
	}, {
		// crypto/mldsa without TLS
		apk: "go-pqc-bin-mldsa-0.0.1-r0.apk",
		want: config.Dependencies{
			Runtime: []string{
				"PQC-MLDSA",
			},
			Provides: []string{
				"cmd:go-pqc-mldsa=0.0.1-r0",
			},
		},
	}, {
		// crypto/x509 makes a crypto/mldsa key of what it parses, and no more
		apk: "go-pqc-bin-parse-0.0.1-r0.apk",
		want: config.Dependencies{
			Provides: []string{
				"cmd:go-pqc-parse=0.0.1-r0",
			},
		},
	}} {
		t.Run(tc.apk, func(t *testing.T) {
			ctx := slogtest.Context(t)
			th := handleFromApk(ctx, t, "generated/x86_64/"+tc.apk, "go-pqc-bin/go-pqc-bin.yaml")
			defer th.exp.Close()

			got := config.Dependencies{}
			if err := Analyze(ctx, th, &got); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("Analyze(): (-want, +got):\n%s", diff)
			}
		})
	}
}

func TestShbangDeps(t *testing.T) {
	ctx := slogtest.Context(t)
	// Generated with `go generate ./...`
	th := handleFromApk(ctx, t, "generated/x86_64/shbang-test-1-r1.apk", "shbang-test.yaml")
	defer th.exp.Close()

	want := config.Dependencies{
		Runtime: []string{
			"cmd:bash",
			"cmd:envDashSCmd",
			"cmd:python3.12",
			"so:ld-linux-x86-64.so.2",
			"so:libc.so.6",
		},
		Provides: nil,
	}

	got := config.Dependencies{}
	if err := Analyze(ctx, th, &got); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Analyze(): (-want, +got):\n%s", diff)
	}
}

func TestGetShbang(t *testing.T) {
	for i, td := range []struct {
		content string
		want    string
		wantErr string
	}{
		{"#!/usr/bin/env bash\n", "bash", ""},
		{"#!/usr/bin/env python3.12\nwith open...\n", "python3.12", ""},
		// /bin/sh is explicitly ignored.
		{"#!/bin/sh\necho hi world\n", "", ""},
		{"#!/bin/dash\necho hi world\n", "/bin/dash", ""},
		{"#!/usr/bin/env -S bash -x\necho hi world\n", "bash", ""},
		{"#!/usr/bin/env bash -x\necho hi world\n", "bash", "multiple arguments"},
		{"cs101 assignment", "", ""},
		// no carriage return in file
		{"#!/usr/bin/perl", "/usr/bin/perl", ""},
		// empty shebang (just "#!" with whitespace) - regression test for index out of range panic
		{"#!   \n", "", ""},
		{"#!\t\n", "", ""},
		{"#!\n", "", ""},
	} {
		got, gotErr := getShbang(bytes.NewReader([]byte(td.content)))
		if td.wantErr != "" {
			if gotErr == nil {
				t.Errorf("%d - expected err, got %s", i, got)
			} else if matched, err := regexp.MatchString(td.wantErr, fmt.Sprintf("%v", gotErr)); err != nil {
				t.Errorf("%d - bad test, failed regexp.Match(%s)", i, td.wantErr)
			} else if !matched {
				t.Errorf("%d - expected err '%s', got '%s'", i, td.wantErr, gotErr)
			}
		} else {
			if gotErr != nil {
				t.Errorf("%d - unexpected err %v", i, gotErr)
				continue
			}
			if td.want != got {
				t.Errorf("%d - got %d '%s', expected %d '%s'", i, len(got), got, len(td.want), td.want)
			}
		}
	}
}

func TestLdSoConfD(t *testing.T) {
	ctx := slogtest.Context(t)
	// Generated with `go generate ./...`
	th := handleFromApk(ctx, t, "generated/x86_64/ld-so-conf-d-test-1-r1.apk", "ld-so-conf-d-test.yaml")
	defer th.exp.Close()

	if extraLibPaths, err := getLdSoConfDLibPaths(ctx, th); err != nil {
		t.Fatal(err)
	} else if extraLibPaths == nil {
		t.Error("getLdSoConfDLibPaths: expected 'my/lib/test', got nil")
	} else if extraLibPaths[0] != "my/lib/test" {
		t.Errorf("getLdSoConfDLibPaths: expected 'my/lib/test', got '%s'", extraLibPaths[0])
	}
}

func TestIsInDir(t *testing.T) {
	tests := []struct {
		path     string
		dirs     []string
		expected bool
	}{
		// Test exact directory matches with and without trailing slash
		{"/dir/file", []string{"/dir"}, true},
		{"/dir/file", []string{"/dir/"}, true},
		// Test that /dir does NOT match /otherdir
		{"/dir/file", []string{"/otherdir"}, false},
		// Test that /dir does NOT match /dir/subdir (without /... suffix)
		{"/dir/subdir/file", []string{"/dir"}, false},
		{"/dir/subdir/file", []string{"/dir/"}, false},
		// Test /dir/... recursive matching
		{"/dir/file", []string{"/dir/..."}, true},
		{"/dir/subdir/file", []string{"/dir/..."}, true},
		{"/dir/subdir/subdir/file", []string{"/dir/..."}, true},
		{"/otherdir/file", []string{"/dir/..."}, false},
		{"/dirother/file", []string{"/dir/..."}, false},
		// Test with relative paths (no leading slash)
		{"usr/lib/file", []string{"usr/lib"}, true},
		{"usr/lib/file", []string{"usr/lib/"}, true},
		{"usr/lib/subdir/file", []string{"usr/lib"}, false},
		{"usr/lib/subdir/file", []string{"usr/lib/..."}, true},
		{"usr/lib/subdir/subdir/file", []string{"usr/lib/..."}, true},
		// Test multiple directories
		{"/dir/file", []string{"/other", "/dir", "/another"}, true},
		{"/dir/file", []string{"/other", "/another"}, false},
		// Edge cases
		{"/dir/file", []string{}, false},
		{"/file", []string{"/"}, true},
	}

	for _, tt := range tests {
		result := isInDir(tt.path, tt.dirs)
		if result != tt.expected {
			t.Errorf("isInDir(%q, %v) = %v, expected %v", tt.path, tt.dirs, result, tt.expected)
		}
	}
}

func TestGoSupportsLibcrypto4(t *testing.T) {
	for _, tc := range []struct {
		goPackage string
		want      bool
	}{
		{"", false},
		{"go-1.27-1.27.1-r0", false},
		{"go-geomys-1.27-1.27.1-r0", false},
		{"go-msft-1.26-1.26.5.1-r3", false},
		{"go-msft-1.27-1.27.1.1-r9", false},
		{"go-msft-1.27-1.27.1.2-r0", false},
		{"go-msft-1.27-1.27.1.2-r1", true},
		{"go-msft-1.27-1.27.1.2-r2", true},
		{"go-msft-1.27-1.27.1.3-r0", true},
		{"go-msft-1.27-1.27.2.1-r0", true},
		{"go-msft-1.28-1.28.0.1-r0", true},
		{"go-msft-1.30-1.30.0.1-r0", true},
		{"go-msft-garbage", false},
	} {
		if got := goSupportsLibcrypto4(tc.goPackage); got != tc.want {
			t.Errorf("goSupportsLibcrypto4(%q) = %v, want %v", tc.goPackage, got, tc.want)
		}
	}
}

func TestMsftToolsetSupportsLibcrypto4(t *testing.T) {
	for _, tc := range []struct {
		toolset string
		want    bool
	}{
		{"", false},
		{"go1.26.9", true},
		{"go1.26.8-microsoft", false},
		{"go1.26.9-microsoft", true},
		{"go1.26.10-microsoft", true},
		{"go1.26.9.1-microsoft", true},
		{"go1.25.20-microsoft", false},
		{"go1.27.1-microsoft", false},
		{"go1.260.1-microsoft", false},
		{"1.26.9-microsoft", false},
		{"gogarbage", false},
	} {
		if got := msftToolsetSupportsLibcrypto4(tc.toolset); got != tc.want {
			t.Errorf("msftToolsetSupportsLibcrypto4(%q) = %v, want %v", tc.toolset, got, tc.want)
		}
	}
}

func TestGoPQCToolchain(t *testing.T) {
	// what wolfi's go-1.27 stamps
	chainguard := debug.BuildSetting{Key: "chainguard_go_package", Value: "go-1.27-1.27.5-r0"}

	for _, tc := range []struct {
		name      string
		goVersion string
		settings  []debug.BuildSetting
		want      string
	}{
		{"release", "go1.27.5", []debug.BuildSetting{chainguard}, "go1.27.5"},
		{"release candidate", "go1.27rc1", []debug.BuildSetting{chainguard}, "go1.27rc1"},
		{"release without post-quantum cryptography", "go1.23.12", []debug.BuildSetting{chainguard}, "go1.23.12"},
		{"experiment", "go1.27.5 X:jsonv2", []debug.BuildSetting{chainguard}, "go1.27.5"},
		{"other settings", "go1.27.5", []debug.BuildSetting{
			{Key: "-buildmode", Value: "exe"},
			chainguard,
			{Key: "CGO_ENABLED", Value: "0"},
			{Key: "GOFIPS140", Value: "off"},
			{Key: "microsoft_systemcrypto", Value: "0"},
		}, "go1.27.5"},

		{"development toolchain", "devel go1.28-9f3b1c2 Tue Dec 1 10:00:00 2026 +0000", []debug.BuildSetting{chainguard}, ""},
		{"no version", "", []debug.BuildSetting{chainguard}, ""},
		{"not a version", "1.27.5", []debug.BuildSetting{chainguard}, ""},

		{"upstream toolchain", "go1.27.5", nil, ""},
		{"upstream toolchain with settings", "go1.27.5", []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "0"}}, ""},
		{"empty toolchain package", "go1.27.5", []debug.BuildSetting{{Key: "chainguard_go_package", Value: ""}}, ""},

		{"go-geomys", "go1.27.5", []debug.BuildSetting{
			{Key: "chainguard_go_package", Value: "go-geomys-1.27-1.27.5-r0"},
			{Key: "chainguard_cryptographic_module", Value: "geomys"},
			{Key: "chainguard_entropy_source", Value: "geomys"},
			{Key: "GOFIPS140", Value: "v1.0.0-c2097c7c"},
		}, ""},
		{"go-msft", "go1.27.5", []debug.BuildSetting{
			{Key: "chainguard_go_package", Value: "go-msft-1.27-1.27.5.1-r0"},
			{Key: "chainguard_cryptographic_module", Value: "openssl+geomys"},
			{Key: "chainguard_entropy_source", Value: "openssl+geomys"},
			{Key: "microsoft_systemcrypto", Value: "1"},
		}, ""},
		{"cryptographic module", "go1.27.5", []debug.BuildSetting{chainguard, {Key: "chainguard_cryptographic_module", Value: "geomys"}}, ""},
		{"cryptographic module first", "go1.27.5", []debug.BuildSetting{{Key: "chainguard_cryptographic_module", Value: "geomys"}, chainguard}, ""},
		{"GOFIPS140 snapshot", "go1.27.5", []debug.BuildSetting{chainguard, {Key: "GOFIPS140", Value: "v1.0.0"}}, ""},
		{"GOFIPS140 latest", "go1.27.5", []debug.BuildSetting{chainguard, {Key: "GOFIPS140", Value: "latest"}}, ""},
		{"systemcrypto", "go1.27.5", []debug.BuildSetting{chainguard, {Key: "microsoft_systemcrypto", Value: "1"}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := goPQCToolchain(&buildinfo.BuildInfo{GoVersion: tc.goVersion, Settings: tc.settings})
			if got != tc.want || ok != (tc.want != "") {
				t.Errorf("goPQCToolchain() = %q, %v, want %q, %v", got, ok, tc.want, tc.want != "")
			}
		})
	}
}

func TestGoCMVPPackages(t *testing.T) {
	var (
		cmvp5247 = []string{"NIST-CMVP-5247", "NIST-ESV-318"}
		cmvp5581 = []string{"NIST-CMVP-5581", "NIST-ESV-318"}
	)
	geomys := func(entropy, gofips140 string) []debug.BuildSetting {
		return []debug.BuildSetting{
			{Key: "chainguard_go_package", Value: "go-geomys-1.27-1.27.5-r0"},
			{Key: "chainguard_cryptographic_module", Value: "geomys"},
			{Key: "chainguard_entropy_source", Value: entropy},
			{Key: "GOFIPS140", Value: gofips140},
		}
	}
	for _, tc := range []struct {
		name     string
		settings []debug.BuildSetting
		want     []string
	}{
		{"go-geomys v1.0.0", geomys("geomys", "v1.0.0-c2097c7c"), cmvp5247},
		{"go-geomys v1.0.0 without entropy source", geomys("", "v1.0.0-c2097c7c"), nil},
		{"go-geomys v1.26.0", geomys("geomys", "v1.26.0-cd900eea"), cmvp5581},
		{"go-geomys v1.26.0 without entropy source", geomys("", "v1.26.0-cd900eea"), cmvp5581},
		{"go-geomys v1.26.0 module only", []debug.BuildSetting{
			{Key: "chainguard_cryptographic_module", Value: "geomys"},
			{Key: "GOFIPS140", Value: "v1.26.0-cd900eea"},
		}, cmvp5581},
		{"go-msft v1.0.0", []debug.BuildSetting{
			{Key: "chainguard_cryptographic_module", Value: "openssl+geomys"},
			{Key: "chainguard_entropy_source", Value: "openssl+geomys"},
			{Key: "GOFIPS140", Value: "v1.0.0-c2097c7c"},
			{Key: "microsoft_systemcrypto", Value: "1"},
		}, cmvp5247},
		{"go-msft v1.26.0", []debug.BuildSetting{
			{Key: "chainguard_cryptographic_module", Value: "openssl+geomys"},
			{Key: "GOFIPS140", Value: "v1.26.0-cd900eea"},
			{Key: "microsoft_systemcrypto", Value: "1"},
		}, cmvp5581},

		{"snapshot", geomys("geomys", "v1.26.0"), nil},
		{"latest", geomys("geomys", "latest"), nil},
		{"unknown module version", geomys("geomys", "v1.27.0-0123abcd"), nil},
		{"no GOFIPS140", geomys("geomys", ""), nil},
		{"upstream toolchain v1.0.0", []debug.BuildSetting{{Key: "GOFIPS140", Value: "v1.0.0-c2097c7c"}}, nil},
		{"upstream toolchain v1.26.0", []debug.BuildSetting{{Key: "GOFIPS140", Value: "v1.26.0-cd900eea"}}, nil},
		{"wolfi toolchain v1.26.0", []debug.BuildSetting{
			{Key: "chainguard_go_package", Value: "go-1.27-1.27.5-r0"},
			{Key: "GOFIPS140", Value: "v1.26.0-cd900eea"},
		}, nil},
		{"other cryptographic module", []debug.BuildSetting{
			{Key: "chainguard_cryptographic_module", Value: "openssl"},
			{Key: "GOFIPS140", Value: "v1.26.0-cd900eea"},
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if diff := cmp.Diff(tc.want, goCMVPPackages(tc.settings)); diff != "" {
				t.Errorf("goCMVPPackages(): (-want, +got):\n%s", diff)
			}
		})
	}
}

func TestGoPQCPackages(t *testing.T) {
	const (
		tlsClient = "crypto/tls.Client"
		keygen    = "crypto/mlkem.GenerateKey768"
		verify    = "crypto/mldsa.Verify"
		// the packages that make keys of their own
		hpke = "crypto/hpke"
		x509 = "crypto/x509"
	)
	var (
		mlkem  = []string{"PQC-MLKEM"}
		mldsa  = []string{"PQC-MLDSA"}
		tls124 = []string{"PQC-MLKEM", "PQC-RFC-10024"}
		tls127 = []string{"PQC-DRAFT-IETF-TLS-MLDSA", "PQC-DRAFT-IETF-TLS-MLKEM", "PQC-MLDSA", "PQC-MLKEM", "PQC-RFC-10024"}
	)

	run := func(name, goVersion string, names, want []string) {
		t.Run(name, func(t *testing.T) {
			linked := map[string]bool{}
			for _, name := range names {
				linked[name] = true
			}
			if diff := cmp.Diff(want, goPQCPackages(goVersion, linked)); diff != "" {
				t.Errorf("goPQCPackages(): (-want, +got):\n%s", diff)
			}
		})
	}

	for _, tc := range []struct {
		name      string
		goVersion string
		linked    []string
		want      []string
	}{
		{"nothing", "go1.27.5", nil, nil},

		// crypto/tls gained the first RFC 10024 group in Go 1.24, and
		// ML-DSA signatures and MLKEM1024 in Go 1.27
		{"tls, go 1.23", "go1.23.12", []string{tlsClient}, nil},
		{"tls, go 1.24 release candidate", "go1.24rc1", []string{tlsClient}, tls124},
		{"tls, go 1.24", "go1.24.0", []string{tlsClient}, tls124},
		{"tls, go 1.25", "go1.25.8", []string{tlsClient}, tls124},
		{"tls, go 1.26", "go1.26.4", []string{tlsClient}, tls124},
		{"tls, go 1.27 release candidate", "go1.27rc1", []string{tlsClient}, tls127},
		{"tls, go 1.27", "go1.27.5", []string{tlsClient}, tls127},
		{"tls, go 1.28", "go1.28.0", []string{tlsClient}, tls127},
		{"tls, go 1.100", "go1.100.0", []string{tlsClient}, tls127},

		// what a TLS binary links of the other packages adds nothing
		{"tls and the rest, go 1.26", "go1.26.4", append([]string{tlsClient, keygen, hpke, x509}, goMLKEMKeyFuncs...), tls124},
		{"tls and the rest, go 1.27", "go1.27.5", append(append([]string{tlsClient, keygen, verify, hpke, x509}, goMLKEMKeyFuncs...), goMLDSAKeyFuncs...), tls127},

		{"crypto/mlkem and crypto/mldsa", "go1.27.5", []string{keygen, verify}, []string{"PQC-MLDSA", "PQC-MLKEM"}},
		{"crypto/mlkem and tls, go 1.25", "go1.25.8", []string{keygen, tlsClient}, tls124},

		// everything that imports net/http, from Go 1.26 and from Go 1.27
		{"unused crypto/hpke", "go1.26.4", append([]string{hpke, x509}, goMLKEMKeyFuncs...), nil},
		{"unused crypto/hpke and crypto/x509", "go1.27.5", append(append([]string{hpke, x509}, goMLKEMKeyFuncs...), goMLDSAKeyFuncs...), nil},

		// a method may be linked without a caller, and only goPQCNames count
		{"methods", "go1.27.5", []string{
			"crypto/mlkem.(*EncapsulationKey768).Encapsulate",
			"crypto/mlkem.(*DecapsulationKey768).Decapsulate",
			"crypto/mldsa.(*PrivateKey).Sign",
			"crypto/tls.(*Conn).HandshakeContext",
		}, nil},
		{"other functions", "go1.27.5", []string{"crypto/tls.init", "crypto/hpke.DHKEM", "crypto/hpke.NewKEM", "main.main"}, nil},
	} {
		run(tc.name, tc.goVersion, tc.linked, tc.want)
	}

	// each function is enough
	for _, name := range goTLSFuncs {
		run(name, "go1.27.5", []string{name}, tls127)
	}
	for _, name := range goMLKEMFuncs {
		run(name+", go 1.24", "go1.24.0", []string{name}, mlkem)
		run(name+", go 1.27", "go1.27.5", []string{name}, mlkem)
		run(name+" with crypto/hpke", "go1.27.5", []string{name, hpke}, mlkem)
	}
	for _, name := range goMLKEMKeyFuncs {
		run(name+", go 1.24", "go1.24.0", []string{name}, mlkem)
		run(name+", go 1.27", "go1.27.5", []string{name}, mlkem)
		run(name+" with crypto/x509", "go1.27.5", []string{name, x509}, mlkem)
		// crypto/hpke links it
		run(name+" with crypto/hpke", "go1.27.5", []string{name, hpke}, nil)
	}
	for _, name := range goHPKEMLKEMFuncs {
		run(name+", go 1.26", "go1.26.4", append([]string{name, hpke}, goMLKEMKeyFuncs...), mlkem)
		run(name+", go 1.27", "go1.27.5", append([]string{name, hpke}, goMLKEMKeyFuncs...), mlkem)
	}
	for _, name := range goMLDSAFuncs {
		run(name, "go1.27.5", []string{name}, mldsa)
		run(name+" with crypto/x509", "go1.27.5", []string{name, x509}, mldsa)
	}
	for _, name := range goMLDSAKeyFuncs {
		run(name, "go1.27.5", []string{name}, mldsa)
		run(name+" with crypto/hpke", "go1.27.5", []string{name, hpke}, mldsa)
		// crypto/x509 links it
		run(name+" with crypto/x509", "go1.27.5", []string{name, x509}, nil)
	}

	t.Run("nil", func(t *testing.T) {
		// what goLinked returns for a binary that it cannot read
		if got := goPQCPackages("go1.27.5", nil); got != nil {
			t.Errorf("goPQCPackages() = %v, want none", got)
		}
	})
}

func TestGoPQCRules(t *testing.T) {
	// the indicator packages of wolfi-dev/os
	known := []string{
		"PQC-DRAFT-IETF-TLS-MLDSA",
		"PQC-DRAFT-IETF-TLS-MLKEM",
		"PQC-MLDSA",
		"PQC-MLKEM",
		"PQC-RFC-10024",
		"PQC-SLHDSA",
	}
	for i, rule := range goPQCRules {
		if !version.IsValid(rule.since) {
			t.Errorf("rule %d: since %q is not a Go version", i, rule.since)
		}
		if len(rule.uses) == 0 {
			t.Errorf("rule %d: no functions", i)
		}
		for _, name := range rule.uses {
			// the linker keeps methods that nothing calls
			if strings.ContainsAny(name, "()") {
				t.Errorf("rule %d: %q is a method", i, name)
			}
			if pkg, fn, ok := strings.Cut(name, "."); !ok || fn == "" || !strings.HasPrefix(pkg, "crypto/") {
				t.Errorf("rule %d: %q is not a function of a crypto package", i, name)
			}
			if strings.HasPrefix(name, rule.unless+".") {
				t.Errorf("rule %d: %q is in %s, which voids the rule", i, name, rule.unless)
			}
		}
		if len(rule.packages) == 0 {
			t.Errorf("rule %d: no packages", i)
		}
		for _, pkg := range rule.packages {
			if !slices.Contains(known, pkg) {
				t.Errorf("rule %d: unknown package %q", i, pkg)
			}
		}
	}

	funcs, pkgs := goPQCNames()
	for i, name := range funcs {
		if slices.Contains(funcs[:i], name) {
			t.Errorf("goPQCNames() has function %q twice", name)
		}
	}
	want := len(goMLKEMFuncs) + len(goMLKEMKeyFuncs) + len(goHPKEMLKEMFuncs) + len(goMLDSAFuncs) + len(goMLDSAKeyFuncs) + len(goTLSFuncs)
	if len(funcs) != want {
		t.Errorf("goPQCNames() has %d functions, want %d", len(funcs), want)
	}
	if diff := cmp.Diff([]string{"crypto/hpke", "crypto/x509"}, pkgs); diff != "" {
		t.Errorf("goPQCNames() packages: (-want, +got):\n%s", diff)
	}
}

// TestGoLinked builds the commands of testdata/go-pqc-bin with the toolchain
// that runs the tests. It fails when a Go release renames what goPQCRules look
// for, moves it, or starts to link it into a program that does not use it.
func TestGoLinked(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go toolchain in PATH")
	}
	env := append(os.Environ(), "GOOS=linux", "GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local")
	goEnv := func(name string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), goBin, "env", name)
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %v", cmd.Args, err)
		}
		return strings.TrimSpace(string(out))
	}
	// the commands need crypto/mldsa, and the packages depend on the release
	goVersion := goEnv("GOVERSION")
	if !version.IsValid(goVersion) || version.Compare(goVersion, "go1.27") < 0 {
		t.Skipf("needs a release of Go 1.27 or newer, have %q", goVersion)
	}
	// the go command leaves cgo off where it finds no C compiler for linux
	haveCgo := goEnv("CGO_ENABLED") == "1"

	var (
		mlkem = []string{"PQC-MLKEM"}
		mldsa = []string{"PQC-MLDSA"}
		tls   = []string{"PQC-DRAFT-IETF-TLS-MLDSA", "PQC-DRAFT-IETF-TLS-MLKEM", "PQC-MLDSA", "PQC-MLKEM", "PQC-RFC-10024"}

		stripped = []string{"-ldflags=-s -w"}
		pie      = []string{"-buildmode=pie", "-ldflags=-s -w"}
		// the C linker links these, as it does a binary that has C code
		extld    = []string{"-ldflags=-s -w -linkmode=external"}
		extldPIE = []string{"-buildmode=pie", "-ldflags=-s -w -linkmode=external"}
	)
	funcs, pkgs := goPQCNames()
	for _, tc := range []struct {
		pkg  string
		cgo  bool
		args []string
		want []string
	}{
		{pkg: "client", want: tls},
		{pkg: "client", args: stripped, want: tls},
		{pkg: "client", args: pie, want: tls},
		{pkg: "client", cgo: true, args: extld, want: tls},
		{pkg: "client", cgo: true, args: extldPIE, want: tls},
		{pkg: "server", args: stripped, want: tls},
		{pkg: "quic", args: stripped, want: tls},
		// never serves TLS, but the server of net/http links crypto/tls.Client
		{pkg: "plainhttp", args: stripped, want: tls},

		{pkg: "mlkem", want: mlkem},
		{pkg: "mlkem", args: stripped, want: mlkem},
		{pkg: "mlkem", args: pie, want: mlkem},
		{pkg: "mlkemkey", args: stripped, want: mlkem},
		{pkg: "hpke", args: stripped, want: mlkem},

		{pkg: "mldsa", want: mldsa},
		{pkg: "mldsa", args: stripped, want: mldsa},
		{pkg: "mldsa", args: pie, want: mldsa},
		{pkg: "mldsakey", args: stripped, want: mldsa},

		{pkg: "unused"},
		{pkg: "unused", args: stripped},
		{pkg: "unused", args: pie},
		{pkg: "unused", cgo: true, args: extldPIE},
		{pkg: "parse"},
		{pkg: "parse", args: stripped},
	} {
		t.Run(strings.Join(append([]string{tc.pkg}, tc.args...), " "), func(t *testing.T) {
			cgo := "CGO_ENABLED=0"
			if tc.cgo {
				if !haveCgo {
					t.Skip("no C compiler for linux")
				}
				cgo = "CGO_ENABLED=1"
			}

			bin := filepath.Join(t.TempDir(), tc.pkg)
			args := append([]string{"build", "-trimpath", "-buildvcs=false", "-o", bin}, tc.args...)
			cmd := exec.CommandContext(t.Context(), goBin, append(args, "./"+tc.pkg)...)
			cmd.Dir = filepath.Join("testdata", "go-pqc-bin")
			cmd.Env = append(slices.Clip(env), cgo)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %v\n%s", cmd.Args, err, out)
			}

			ef, err := elf.Open(bin)
			if err != nil {
				t.Fatal(err)
			}
			defer ef.Close()

			linked, err := goLinked(ef, funcs, pkgs)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, goPQCPackages(goVersion, linked)); diff != "" {
				t.Errorf("goPQCPackages(): (-want, +got):\n%s\nlinked: %v", diff, linked)
			}
		})
	}
}

func TestGoLinkedNoPclntab(t *testing.T) {
	// a C library has no pclntab, so what it links is not known
	th := handleFromApk(slogtest.Context(t), t, "libcap-2.69-r0.apk", "libcap.yaml")
	defer th.exp.Close()

	file, err := th.exp.TarFS.Open("usr/lib/libcap.so.2.69")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	ef, err := elf.NewFile(file.(io.ReaderAt))
	if err != nil {
		t.Fatal(err)
	}
	defer ef.Close()

	funcs, pkgs := goPQCNames()
	if got, err := goLinked(ef, funcs, pkgs); err == nil {
		t.Errorf("goLinked() = %v, want an error", got)
	}
}

func TestReaderContains(t *testing.T) {
	// a function, a longer one, and a package
	needles := [][]byte{
		[]byte("\x00crypto/tls.Client\x00"),
		[]byte("\x00crypto/mlkem.NewDecapsulationKey1024\x00"),
		[]byte("\x00crypto/hpke."),
	}
	// readerContains reads this much at a time
	const chunk = 64 << 10
	longest := 0
	for _, needle := range needles {
		longest = max(longest, len(needle))
	}

	// near misses of the needles, end to end
	haystack := func(size int) []byte {
		miss := []byte("\x00crypto/tls.Clien\x00crypto/mlkem.NewDecapsulationKey102\x00crypto/hpk")
		return bytes.Repeat(miss, size/len(miss)+1)[:size]
	}
	// find runs readerContains, and returns the needles that it found
	find := func(t *testing.T, r io.Reader) []int {
		t.Helper()
		found, err := readerContains(r, needles)
		if err != nil {
			t.Fatal(err)
		}
		if len(found) != len(needles) {
			t.Fatalf("readerContains() returned %d results for %d needles", len(found), len(needles))
		}
		var got []int
		for i, ok := range found {
			if ok {
				got = append(got, i)
			}
		}
		return got
	}

	// every position across the first two chunk boundaries, and the ends
	every := []int{0, 1, 3*chunk - longest}
	for _, boundary := range []int{chunk, 2 * chunk} {
		for at := boundary - 2*longest; at <= boundary+2*longest; at++ {
			every = append(every, at)
		}
	}
	// the slow readers only get the positions on and around a boundary
	some := []int{0, chunk - longest, chunk - longest/2, chunk - 1, chunk, chunk + 1, 3*chunk - longest}

	for _, tc := range []struct {
		name      string
		reader    func([]byte) io.Reader
		positions []int
	}{
		{"whole", func(b []byte) io.Reader { return bytes.NewReader(b) }, every},
		{"one byte", func(b []byte) io.Reader { return iotest.OneByteReader(bytes.NewReader(b)) }, some},
		{"half", func(b []byte) io.Reader { return iotest.HalfReader(bytes.NewReader(b)) }, some},
		{"data and EOF", func(b []byte) io.Reader { return iotest.DataErrReader(bytes.NewReader(b)) }, some},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i, needle := range needles {
				for _, at := range tc.positions {
					data := haystack(3 * chunk)
					copy(data[at:], needle)
					if diff := cmp.Diff([]int{i}, find(t, tc.reader(data))); diff != "" {
						t.Errorf("needle %d at %d: readerContains(): (-want, +got):\n%s", i, at, diff)
					}
				}
			}

			// all needles, in either order and in different chunks
			for _, at := range [][3]int{
				{0, longest, 2 * longest},
				{2 * longest, longest, 0},
				{chunk - 1, 2*chunk - 1, 1},
				{2*chunk + 1, 1, chunk + 1},
			} {
				data := haystack(3 * chunk)
				for i, needle := range needles {
					copy(data[at[i]:], needle)
				}
				if diff := cmp.Diff([]int{0, 1, 2}, find(t, tc.reader(data))); diff != "" {
					t.Errorf("needles at %v: readerContains(): (-want, +got):\n%s", at, diff)
				}
			}

			for _, size := range []int{0, 1, longest - 1, longest, chunk - 1, chunk, chunk + 1, 3 * chunk} {
				if got := find(t, tc.reader(haystack(size))); got != nil {
					t.Errorf("%d bytes without a needle: readerContains() found %v, want none", size, got)
				}
			}
		})
	}

	t.Run("nothing in common", func(t *testing.T) {
		// needles that do not start the same way, one of them empty
		data := haystack(3 * chunk)
		copy(data[2*chunk-3:], "needle")
		for _, tc := range []struct {
			needles []string
			want    []bool
		}{
			{[]string{"needle", "\x00crypto/tls.Clien\x00", "missing"}, []bool{true, true, false}},
			{[]string{"missing", "needle"}, []bool{false, true}},
			{[]string{"needle", ""}, []bool{true, true}},
			{[]string{"", "missing"}, []bool{true, false}},
			{[]string{"needle", "need", "needles"}, []bool{true, true, false}},
		} {
			var needles [][]byte
			for _, needle := range tc.needles {
				needles = append(needles, []byte(needle))
			}
			got, err := readerContains(bytes.NewReader(data), needles)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("readerContains(%q): (-want, +got):\n%s", tc.needles, diff)
			}
		}
	})

	t.Run("no needles", func(t *testing.T) {
		found, err := readerContains(bytes.NewReader(haystack(chunk)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(found) != 0 {
			t.Errorf("readerContains() = %v, want none", found)
		}
	})

	t.Run("read error", func(t *testing.T) {
		want := errors.New("read failed")

		// two needles are still missing when the read fails
		data := haystack(chunk + 1)
		copy(data, needles[0])
		r := io.MultiReader(bytes.NewReader(data), iotest.ErrReader(want))
		if _, err := readerContains(r, needles); !errors.Is(err, want) {
			t.Errorf("readerContains() error = %v, want %v", err, want)
		}

		// the rest does not matter once all are found
		copy(data[chunk/4:], needles[1])
		copy(data[chunk/2:], needles[2])
		for _, size := range []int{chunk + 1, 3 * chunk} {
			data := append(data, haystack(size-len(data))...)
			r := io.MultiReader(bytes.NewReader(data), iotest.ErrReader(want))
			if diff := cmp.Diff([]int{0, 1, 2}, find(t, r)); diff != "" {
				t.Errorf("%d bytes: readerContains(): (-want, +got):\n%s", size, diff)
			}
		}
	})
}
