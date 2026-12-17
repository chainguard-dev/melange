// Copyright 2023 Chainguard, Inc.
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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"chainguard.dev/apko/pkg/apk/apk"
	apkofs "chainguard.dev/apko/pkg/apk/fs"
	apko_build "chainguard.dev/apko/pkg/build"
	apko_types "chainguard.dev/apko/pkg/build/types"
	"github.com/chainguard-dev/clog/slogtest"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/stretchr/testify/require"
	"github.com/yookoala/realpath"

	"chainguard.dev/melange/pkg/config"
	"chainguard.dev/melange/pkg/container"
)

const (
	buildUser        = "build"
	etcResolveConf   = "/etc/resolv.conf"
	homeBuild        = "/home/build"
	testImgRef       = "testImageRef"
	testPkgName      = "testPkgName"
	testWorkspaceDir = "/workspace"
)

var gid1000 = uint32(1000)

func defaultEnv(opts ...func(*apko_types.ImageConfiguration)) apko_types.ImageConfiguration {
	env := apko_types.ImageConfiguration{
		Accounts: apko_types.ImageAccounts{
			Groups: []apko_types.Group{{GroupName: "build", GID: 1000, Members: []string{buildUser}}},
			Users:  []apko_types.User{{UserName: "build", UID: 1000, GID: apko_types.GID(&gid1000)}},
		},
	}

	for _, opt := range opts {
		opt(&env)
	}

	return env
}

func TestGuestRepositoryKeys(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	want := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	modulus := base64.RawURLEncoding.EncodeToString(key.N.Bytes())

	mux := http.NewServeMux()
	mux.HandleFunc("/plain/apk-configuration", http.NotFound)
	mux.HandleFunc("/{repo}/apk-configuration", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"jwks_uri":"https://%s/%s/jwks"}`, r.Host, r.PathValue("repo"))
	})
	mux.HandleFunc("/{repo}/jwks", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":"%s","n":"%s","e":"AQAB"}]}`, r.PathValue("repo"), modulus)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	test := Test{ExtraRepos: []string{server.URL + "/extra", server.URL + "/plain", t.TempDir()}}
	cfg := apko_types.ImageConfiguration{Contents: apko_types.ImageContents{
		Repositories:      []string{server.URL + "/regular"},
		BuildRepositories: []string{server.URL + "/build"},
	}}
	tests := []struct {
		name             string
		ignoreSignatures bool
		installed        []byte
		wantErr          string
	}{
		{name: "discovered keys"},
		{name: "ignore signatures", ignoreSignatures: true},
		{name: "matching installed key", installed: want},
		{name: "conflicting installed key", installed: []byte("different"), wantErr: "conflicts with an existing key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			guest := apkofs.NewMemFS()
			bc, err := apko_build.New(t.Context(), guest,
				apko_build.WithImageConfiguration(cfg),
				apko_build.WithExtraBuildRepos(test.ExtraRepos),
				apko_build.WithIgnoreSignatures(tt.ignoreSignatures),
				apko_build.WithTransport(server.Client().Transport),
				apko_build.WithCache(t.TempDir(), false, apk.NewCache(true)),
				apko_build.WithPreResolvedPackages(nil),
			)
			require.NoError(t, err)
			const installedPath = "etc/apk/keys/regular.rsa.pub"
			if tt.installed != nil {
				require.NoError(t, guest.WriteFile(installedPath, tt.installed, 0o644))
			}

			err = test.buildGuestImage(t.Context(), bc)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				got, err := guest.ReadFile(installedPath)
				require.NoError(t, err)
				require.Equal(t, tt.installed, got)
				return
			}
			require.NoError(t, err)
			entries, err := guest.ReadDir("etc/apk/keys")
			require.NoError(t, err)
			require.Len(t, entries, 2)
			for _, name := range []string{"regular", "extra"} {
				got, err := guest.ReadFile("etc/apk/keys/" + name + ".rsa.pub")
				require.NoError(t, err)
				require.Equal(t, want, got)
			}
		})
	}
}

func TestBuildWorkspaceConfig(t *testing.T) {
	tmpDir := t.TempDir()
	// realpath is used to get the real path of the temp dir
	tmpDirReal, err := realpath.Realpath(tmpDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Just define the base stuff here that we can then
	// modify in the tests.
	baseTest := Test{
		WorkspaceDir: testWorkspaceDir,
	}

	// Just define the base stuff here that we can then
	// modify in the tests.
	wantBase := container.Config{
		Environment:  map[string]string{"HOME": "/root"},
		PackageName:  testPkgName,
		ImgRef:       testImgRef,
		WorkspaceDir: "/workspace",
		Capabilities: container.Capabilities{Networking: true},
		Mounts: []container.BindMount{
			{Source: testWorkspaceDir, Destination: homeBuild},
			{Source: etcResolveConf, Destination: etcResolveConf},
		},
	}

	tests := []struct {
		name    string
		env     map[string]string
		t       *Test
		wantErr string
		want    *container.Config
	}{
		{
			name: "test - no cache dir",
			t:    &baseTest,
			want: func() *container.Config {
				want := wantBase
				return &want
			}(),
		}, {
			name: "test - with cache dir, exists",
			t: func() *Test {
				cacheT := baseTest
				cacheT.CacheDir = tmpDirReal
				return &cacheT
			}(),
			want: func() *container.Config {
				want := wantBase
				want.Mounts = append(want.Mounts, container.BindMount{Source: tmpDirReal, Destination: "/var/cache/melange"})
				want.CacheDir = tmpDirReal
				return &want
			}(),
		}, {
			name: "test - with cache dir, exists, environment",
			t: func() *Test {
				cacheT := baseTest
				cacheT.CacheDir = tmpDirReal
				return &cacheT
			}(),
			env: map[string]string{"FOO": "bar", "BAZ": "zzz"},
			want: func() *container.Config {
				want := wantBase
				want.Mounts = append(want.Mounts, container.BindMount{Source: tmpDirReal, Destination: "/var/cache/melange"})
				want.Environment = map[string]string{"FOO": "bar", "BAZ": "zzz", "HOME": "/root"}
				want.CacheDir = tmpDirReal
				return &want
			}(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := slogtest.Context(t)
			got, gotErr := tt.t.buildWorkspaceConfig(ctx, testImgRef, testPkgName, apko_types.ImageConfiguration{Environment: tt.env}, config.Capabilities{})
			if gotErr != nil {
				if tt.wantErr == "" {
					t.Fatalf("unexpected error: %v", gotErr)
				}
				if !strings.Contains(gotErr.Error(), tt.wantErr) {
					t.Fatalf("expected error to contain %q, got %q", tt.wantErr, gotErr.Error())
				}
			} else {
				if tt.wantErr != "" {
					t.Fatalf("expected error %q, got nil", tt.wantErr)
				}
				if !cmp.Equal(tt.want, got) {
					t.Errorf("%s", cmp.Diff(tt.want, got))
				}
			}
		})
	}
}

func TestNewTestWithoutRunner(t *testing.T) {
	ctx := slogtest.Context(t)
	_, err := NewTest(ctx,
		WithTestConfig(filepath.Join("testdata", "test_configuration_load", "py3-pandas.melange.yaml")),
		WithTestWorkspaceDir(t.TempDir()),
	)
	if err != nil {
		t.Fatalf("NewTest without runner should succeed for compile-only use: %v", err)
	}
}

// TestConfigurationLoad is the main set of tests for loading a configuration
// file for tests. When in doubt, add your test here.
func TestConfigurationLoad(t *testing.T) {
	tests := []struct {
		name                string
		skipConfigCleanStep bool
		requireErr          require.ErrorAssertionFunc
		expected            *config.Configuration
	}{
		{
			name:       "range-subpackages",
			requireErr: require.NoError,
			expected: &config.Configuration{
				Package: config.Package{
					Name:      "hello",
					Version:   "world",
					Resources: &config.Resources{},
				},
				Test: &config.Test{
					Environment: defaultEnv(),
					Pipeline: []config.Pipeline{
						{
							Name: "hello",
							Runs: "world",
						},
					},
				},
				Subpackages: []config.Subpackage{{
					Name: "cats",
					Test: &config.Test{
						Environment: defaultEnv(),
						Pipeline: []config.Pipeline{{
							Runs: "cats are angry",
						}},
					},
				}, {
					Name: "dogs",
					Test: &config.Test{
						Environment: defaultEnv(),
						Pipeline: []config.Pipeline{{
							Runs: "dogs are loyal",
						}},
					},
				}, {
					Name: "turtles",
					Test: &config.Test{
						Environment: defaultEnv(),
						Pipeline: []config.Pipeline{{
							Runs: "turtles are slow",
						}},
					},
				}, {
					Name: "donatello",
					Test: &config.Test{
						Environment: defaultEnv(),
						Pipeline: []config.Pipeline{
							{
								Runs: "donatello's color is purple",
							},
							{
								Uses: "go/build",
								With: map[string]string{"packages": "purple"},
							},
						},
					},
				}, {
					Name: "leonardo",
					Test: &config.Test{
						Environment: defaultEnv(),
						Pipeline: []config.Pipeline{
							{
								Runs: "leonardo's color is blue",
							},
							{
								Uses: "go/build",
								With: map[string]string{"packages": "blue"},
							},
						},
					},
				}, {
					Name: "michelangelo",
					Test: &config.Test{
						Environment: defaultEnv(),
						Pipeline: []config.Pipeline{
							{
								Runs: "michelangelo's color is orange",
							},
							{
								Uses: "go/build",
								With: map[string]string{"packages": "orange"},
							},
						},
					},
				}, {
					Name: "raphael",
					Test: &config.Test{
						Environment: defaultEnv(),
						Pipeline: []config.Pipeline{
							{
								Runs: "raphael's color is red",
							},
							{
								Uses: "go/build",
								With: map[string]string{"packages": "red"},
							},
						},
					},
				}, {
					Name: "simple",
					Test: &config.Test{
						Environment: defaultEnv(),
						Pipeline: []config.Pipeline{
							{
								Runs: "simple-runs",
							}, {
								Uses: "simple-uses",
							},
						},
					},
				}},
			},
		}, {
			name:       "py3-pandas",
			requireErr: require.NoError,
			expected: &config.Configuration{
				Package: config.Package{
					Name:      "py3-pandas",
					Version:   "2.1.3",
					Resources: &config.Resources{},
				},
				Test: &config.Test{
					Environment: defaultEnv(func(env *apko_types.ImageConfiguration) {
						env.Contents.Packages = []string{"busybox", "python-3"}
					}),
					Pipeline: []config.Pipeline{
						{
							Runs: "python3 ./py3-pandas-test.py\n",
						}, {
							Uses: "test-uses",
							With: map[string]string{"test-with": "test-with-value"},
						},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := slogtest.Context(t)
			tctx := Test{
				ConfigFile: filepath.Join("testdata", "test_configuration_load", fmt.Sprintf("%s.melange.yaml", tt.name)),
			}

			cfg, err := config.ParseConfiguration(ctx, tctx.ConfigFile)
			tt.requireErr(t, err)

			if !tt.skipConfigCleanStep {
				cleanTestConfig(cfg)
			}

			if tt.expected == nil {
				if cfg != nil {
					t.Fatalf("actual didn't match expected (want nil, got config)")
				}
			} else {
				if d := cmp.Diff(
					*tt.expected,
					*cfg,
					cmpopts.IgnoreUnexported(config.Pipeline{}, config.Configuration{}),
				); d != "" {
					t.Fatalf("actual didn't match expected (-want, +got): %s", d)
				}
			}
		})
	}
}
