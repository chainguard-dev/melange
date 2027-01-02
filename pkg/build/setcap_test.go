package build

import (
	"os"
	"path/filepath"
	"testing"

	apkofs "chainguard.dev/apko/pkg/apk/fs"
	"github.com/stretchr/testify/require"

	"chainguard.dev/melange/pkg/config"
)

// setcap is accepted on the package and on its subpackages, so the declared
// capabilities have to reach the files of both.
func TestApplyCapabilities(t *testing.T) {
	ctx := t.Context()

	configFile := filepath.Join(t.TempDir(), "melange.yaml")
	require.NoError(t, os.WriteFile(configFile, []byte(`
package:
  name: tools
  version: 1.0.0
  epoch: 0
  description: tools
  setcap:
    - path: /usr/bin/ping
      add:
        cap_net_raw: "+ep"
      reason: opens raw sockets

subpackages:
  - name: tools-admin
    setcap:
      - path: /usr/bin/route
        add:
          cap_net_admin: "+ep"
        reason: changes routes
`), 0o644))
	cfg, err := config.ParseConfiguration(ctx, configFile)
	require.NoError(t, err)

	files := map[string][]byte{
		"tools/usr/bin/ping":        config.EncodeCapability(1<<13, 1<<13, 0), // cap_net_raw=ep
		"tools-admin/usr/bin/route": config.EncodeCapability(1<<12, 1<<12, 0), // cap_net_admin=ep
	}
	workspaceDir := t.TempDir()
	for name := range files {
		path := filepath.Join(workspaceDir, melangeOutputDirName, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte("tool"), 0o755))
	}

	b := &Build{
		Configuration:  cfg,
		WorkspaceDir:   workspaceDir,
		WorkspaceDirFS: apkofs.DirFS(ctx, workspaceDir),
		Runner:         &tarRunner{},
	}
	require.NoError(t, b.applyCapabilities(ctx, b.newPipelineRunner(b.workspaceConfig(ctx))))

	for name, want := range files {
		got, err := b.WorkspaceDirFS.GetXattr(filepath.Join(melangeOutputDirName, name), "security.capability")
		require.NoError(t, err, name)
		require.Equal(t, want, got, name)
	}
}
