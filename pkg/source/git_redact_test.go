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

package source

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	"github.com/chainguard-dev/clog"
	"github.com/stretchr/testify/require"
)

func TestGitCheckoutDoesNotLogCredentials(t *testing.T) {
	const secret = "SUPERSECRET"
	for _, repo := range []string{
		"https://user:" + secret + "@127.0.0.1:1/repo.git",
		"https://" + secret + "@127.0.0.1:1/repo.git",
		// url.Parse rejects this password.
		"https://user:" + secret + "/x@127.0.0.1:1/repo.git",
	} {
		t.Run(redactGitURL(repo), func(t *testing.T) {
			var logs bytes.Buffer
			ctx := clog.WithLogger(context.Background(),
				clog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

			err := GitCheckout(ctx, &GitCheckoutOptions{Repository: repo, Destination: t.TempDir()})
			require.Error(t, err)
			require.Contains(t, logs.String(), "Cloning https://xxxxx@127.0.0.1:1/repo.git")
			require.NotContains(t, logs.String(), secret)
			require.NotContains(t, err.Error(), secret)
		})
	}
}

func TestRedactGitURLKeepsURLsWithoutCredentials(t *testing.T) {
	for _, repo := range []string{
		"https://github.com/chainguard-dev/melange.git",
		"git@github.com:chainguard-dev/melange.git",
		"/tmp/local/repo",
	} {
		require.Equal(t, repo, redactGitURL(repo))
	}
}
