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

package cli

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/chainguard-dev/clog"
	"github.com/stretchr/testify/require"
)

func TestBuildInitramfsDoesNotLogCredentials(t *testing.T) {
	const secret = "SUPERSECRET"
	repo := "https://user:" + secret + "@127.0.0.1:1/os"

	var logs bytes.Buffer
	ctx := clog.WithLogger(context.Background(),
		clog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	err := BuildInitramfs(ctx, filepath.Join(t.TempDir(), "initramfs"), "x86_64", "microvm-init",
		[]string{repo}, nil, []string{repo + "/key.rsa.pub"})
	require.Error(t, err)
	require.Contains(t, logs.String(), "Repositories: [https://user:xxxxx@127.0.0.1:1/os]")
	require.Contains(t, logs.String(), "Extra keys: [https://user:xxxxx@127.0.0.1:1/os/key.rsa.pub]")
	require.NotContains(t, logs.String(), secret)
	require.NotContains(t, err.Error(), secret)
}
