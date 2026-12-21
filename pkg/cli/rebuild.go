package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	goapk "chainguard.dev/apko/pkg/apk/apk"
	apko_types "chainguard.dev/apko/pkg/build/types"
	"chainguard.dev/apko/pkg/sbom/generator/spdx"
	"github.com/chainguard-dev/clog"
	"github.com/google/go-cmp/cmp"
	purl "github.com/package-url/packageurl-go"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"gopkg.in/ini.v1"
	"gopkg.in/yaml.v3"

	"chainguard.dev/melange/pkg/build"
	"chainguard.dev/melange/pkg/config"
)

// addRebuildFlags registers all rebuild command flags to the provided FlagSet using the RebuildFlags struct
func addRebuildFlags(fs *pflag.FlagSet, flags *RebuildFlags) {
	fs.StringVar(&flags.Runner, "runner", "", fmt.Sprintf("which runner to use to enable running commands, default is based on your platform. Options are %q", build.GetAllRunners()))
	fs.BoolVar(&flags.Diff, "diff", true, "fail and show differences between the original and rebuilt packages")
	fs.StringVar(&flags.OutDir, "out-dir", "./rebuilt-packages/", "directory where packages will be output")
	fs.StringVar(&flags.SourceDir, "source-dir", "", "directory where source code is located")
	fs.StringVar(&flags.SourcePackage, "source-package", "", "the <origin>-source APK of the build to rebuild from: its overlay becomes --source-dir and its upstream artifacts the cache, after it is verified against the .source.sha256 the package carries")
	fs.Var(newStrictSourcesValue(&flags.StrictSourcesFromCache), "strict-sources-from-cache", "step kinds (git-checkout, fetch) whose sources are taken only from the cache that --source-package provides (the flag needs --source-package); the rebuild fails instead of fetching them (runs: steps and language package managers are not restricted; see docs/BUILD-CACHE.md)")
	fs.StringVar(&flags.SigningKey, "signing-key", "", "path to the signing key to use for signing the rebuilt packages")
}

// RebuildFlags holds all parsed rebuild command flags
type RebuildFlags struct {
	Runner        string
	OutDir        string
	SourceDir     string
	SourcePackage string
	SigningKey    string
	Diff          bool

	StrictSourcesFromCache []string

	// workDir holds what a rebuild unpacks for itself: the companion, or an
	// empty directory standing in for a source directory nobody gave.
	workDir string
}

// ParseRebuildFlags parses rebuild flags from the provided args and returns a RebuildFlags struct
func ParseRebuildFlags(args []string) (*RebuildFlags, []string, error) {
	flags := &RebuildFlags{}

	fs := pflag.NewFlagSet("rebuild", pflag.ContinueOnError)
	addRebuildFlags(fs, flags)

	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}

	return flags, fs.Args(), nil
}

// RebuildOptions converts RebuildFlags into a slice of build.Option
// This includes all options needed for rebuilding a package from its embedded metadata.
// With no SourceDir, the workspace starts from an empty temporary directory.
// SourcePackage is not supported here: the companion is verified against the
// .source.sha256 pin read from the package itself, which only RebuildCmd does.
func (flags *RebuildFlags) RebuildOptions(ctx context.Context, pkginfo *goapk.PackageInfo, cfg *config.Configuration, cfgpkg *spdx.Package, cfgpurl purl.PackageURL) ([]build.Option, error) {
	if flags.SourcePackage != "" {
		return nil, fmt.Errorf("--source-package needs the .source.sha256 pin from the package being rebuilt; use RebuildCmd")
	}
	return flags.rebuildOptions(ctx, pkginfo, cfg, cfgpkg, cfgpurl, nil)
}

func (flags *RebuildFlags) rebuildOptions(ctx context.Context, pkginfo *goapk.PackageInfo, cfg *config.Configuration, cfgpkg *spdx.Package, cfgpurl purl.PackageURL, pin []byte) ([]build.Option, error) {
	log := clog.FromContext(ctx)
	if flags.StrictSourcesFromCache != nil && flags.SourcePackage == "" {
		return nil, fmt.Errorf("--strict-sources-from-cache needs --source-package; rebuild has no other cache")
	}
	runner, err := getRunner(ctx, flags.Runner, true)
	if err != nil {
		return nil, fmt.Errorf("failed to create runner: %w", err)
	}

	opts := []build.Option{
		build.WithConfigFileRepositoryURL(fmt.Sprintf("https://github.com/%s/%s", cfgpurl.Namespace, cfgpurl.Name)),
		build.WithNamespace(strings.ToLower(strings.TrimPrefix(cfgpkg.Originator, "Organization: "))),
		build.WithConfigFileRepositoryCommit(cfgpkg.Version),
		build.WithConfigFileLicense(cfgpkg.LicenseDeclared),
		build.WithBuildDate(time.Unix(pkginfo.BuildDate, 0).UTC().Format(time.RFC3339)),
		build.WithRunner(runner),
		build.WithOutDir(flags.OutDir),
		build.WithConfiguration(cfg, cfgpurl.Subpath),
		build.WithSigningKey(flags.SigningKey),
		build.WithStrictSourcesFromCache(flags.StrictSourcesFromCache),
	}

	switch {
	case flags.SourcePackage != "":
		// The companion is the source: its overlay is the source directory and
		// its upstream artifacts are the cache, so the rebuild needs neither a
		// checkout of the build repository nor the network. It is used only
		// after it verifies against the pin the binary package carries.
		if pin == nil {
			return nil, fmt.Errorf("%s carries no %s; it was not built with a -source companion, so --source-package cannot be verified against it", pkginfo.Name, ".source.sha256")
		}
		if flags.workDir == "" {
			return nil, fmt.Errorf("rebuild: no working directory for the companion")
		}
		dest, err := os.MkdirTemp(flags.workDir, "source-")
		if err != nil {
			return nil, err
		}
		sp, err := build.ExtractSourcePackage(flags.SourcePackage, pin, dest)
		if err != nil {
			return nil, fmt.Errorf("verifying --source-package: %w", err)
		}
		if sp.Origin != pkginfo.Origin {
			return nil, fmt.Errorf("--source-package holds the source of %s, not of %s", sp.Origin, pkginfo.Origin)
		}
		log.Infof("rebuilding from %s: verified against the package's .source.sha256", flags.SourcePackage)
		opts = append(opts,
			build.WithSourceDir(sp.SourceDir),
			build.WithCacheDir(sp.CacheDir),
			build.WithSourcePackage(true), // re-emit the companion, so it can be compared too
		)
	case flags.SourceDir != "":
		opts = append(opts, build.WithSourceDir(flags.SourceDir))
	default:
		// Not "." -- that would copy whatever the caller's working directory
		// holds into the workspace. Absence means an empty overlay.
		// flags.workDir is set only by RebuildCmd, which removes it after;
		// any other caller gets an empty directory of its own.
		empty, err := os.MkdirTemp(flags.workDir, "melange-rebuild-empty-source-dir-")
		if err != nil {
			return nil, err
		}
		log.Infof("no --source-dir or --source-package given; the workspace starts empty")
		opts = append(opts, build.WithSourceDir(empty))
	}

	return opts, nil
}

// RebuildCmd is the implementation of the rebuild command.
// It rebuilds the provided APK packages using their embedded metadata.
func RebuildCmd(ctx context.Context, flags *RebuildFlags, args []string) error {
	origins := make(map[string]bool)

	workDir, err := os.MkdirTemp("", "melange-rebuild-")
	if err != nil {
		return err
	}
	prevWorkDir := flags.workDir
	flags.workDir = workDir
	defer func() {
		flags.workDir = prevWorkDir
		os.RemoveAll(workDir)
	}()

	for _, a := range args {
		cfg, pkginfo, cfgpkg, pin, err := getConfig(a)
		if err != nil {
			return fmt.Errorf("failed to get config for %s: %w", a, err)
		}

		cfgpurl, err := purl.FromString(cfgpkg.ExternalRefs[0].Locator)
		if err != nil {
			return fmt.Errorf("failed to parse package URL %q: %w", cfgpkg.ExternalRefs[0].Locator, err)
		}

		arch := pkginfo.Arch

		if origins[pkginfo.Origin] {
			clog.Warnf("not rebuilding %q because was already rebuilt", a)
		} else {
			clog.Infof("rebuilding %q", a)
			opts, err := flags.rebuildOptions(ctx, pkginfo, cfg, cfgpkg, cfgpurl, pin)
			if err != nil {
				return fmt.Errorf("getting rebuild options from flags: %w", err)
			}

			if err := BuildCmd(ctx,
				[]apko_types.Architecture{apko_types.ParseArchitecture(pkginfo.Arch)},
				opts...); err != nil {
				return fmt.Errorf("failed to rebuild %q: %w", a, err)
			}

			origins[pkginfo.Origin] = true
		}

		if flags.Diff {
			old := a
			new := filepath.Join(flags.OutDir, arch, fmt.Sprintf("%s-%s.apk", pkginfo.Name, pkginfo.Version))
			clog.Infof("diffing %s and %s", old, new)
			if err := diffAPKs(old, new); err != nil {
				return fmt.Errorf("failed to diff APKs %s and %s: %w", old, new, err)
			}
		}
	}

	// The companion the rebuild ran from should come out of it unchanged too.
	if flags.Diff && flags.SourcePackage != "" {
		_, pkginfo, _, _, err := getConfig(flags.SourcePackage)
		if err != nil {
			return fmt.Errorf("failed to get config for %s: %w", flags.SourcePackage, err)
		}
		new := filepath.Join(flags.OutDir, pkginfo.Arch, fmt.Sprintf("%s-%s.apk", pkginfo.Name, pkginfo.Version))
		clog.Infof("diffing %s and %s", flags.SourcePackage, new)
		if err := diffAPKs(flags.SourcePackage, new); err != nil {
			return fmt.Errorf("failed to diff APKs %s and %s: %w", flags.SourcePackage, new, err)
		}
	}

	return nil
}

func rebuild() *cobra.Command {
	// Create RebuildFlags struct (defaults are set in addRebuildFlags)
	flags := &RebuildFlags{}

	cmd := &cobra.Command{
		Use:               "rebuild",
		DisableAutoGenTag: true,
		SilenceUsage:      true,
		SilenceErrors:     true,
		Short:             "Rebuild a melange package.",
		Long:              "THIS IS AN EXPERIMENTAL FEATURE",
		Hidden:            true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()

			return RebuildCmd(ctx, flags, args)
		},
	}

	// Register all flags using the helper function
	addRebuildFlags(cmd.Flags(), flags)

	return cmd
}

// getConfig reads what a rebuild needs out of an APK's control section and
// SBOM: the resolved configuration, the package info, the SBOM package
// describing the configuration file, and the .source.sha256 pin (nil when the
// package was built without a -source companion).
func getConfig(fn string) (*config.Configuration, *goapk.PackageInfo, *spdx.Package, []byte, error) {
	f, err := os.Open(fn) // #nosec G304 - User-specified APK package for rebuild verification
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to open file %s: %w", fn, err)
	}
	defer f.Close()

	cfg := &config.Configuration{}
	pkginfo := &goapk.PackageInfo{}
	cfgpkg := &spdx.Package{}
	var pin []byte

	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to create gzip reader: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			if cfg.Package.Name == "" {
				return nil, nil, nil, nil, fmt.Errorf("failed to find .melange.yaml in %s", fn)
			}
			if pkginfo.Name == "" {
				return nil, nil, nil, nil, fmt.Errorf("failed to find .PKGINFO in %s", fn)
			}
			if len(cfgpkg.ExternalRefs) == 0 {
				return nil, nil, nil, nil, fmt.Errorf("failed to find SBOM in %s", fn)
			}
			return nil, nil, nil, nil, fmt.Errorf("failed to find necessary rebuild information in %s", fn)
		} else if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to read tar header: %w", err)
		}

		switch hdr.Name {
		case ".melange.yaml":
			cfg = new(config.Configuration)
			if err := yaml.NewDecoder(io.LimitReader(tr, hdr.Size)).Decode(cfg); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("failed to decode .melange.yaml: %w", err)
			}

		case ".PKGINFO":
			i, err := ini.ShadowLoad(tr)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("failed to load .PKGINFO: %w", err)
			}
			pkginfo = new(goapk.PackageInfo)
			if err = i.MapTo(pkginfo); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("failed to map .PKGINFO: %w", err)
			}

		case ".source.sha256":
			pin, err = io.ReadAll(io.LimitReader(tr, hdr.Size))
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("failed to read .source.sha256: %w", err)
			}

		case fmt.Sprintf("var/lib/db/sbom/%s-%s.spdx.json", pkginfo.Name, pkginfo.Version),
			fmt.Sprintf("var/lib/db/sbom/%s-%s-r%d.spdx.json", cfg.Package.Name, cfg.Package.Version, cfg.Package.Epoch):
			doc := new(spdx.Document)
			if err := json.NewDecoder(io.LimitReader(tr, hdr.Size)).Decode(doc); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("failed to decode SBOM: %w", err)
			}

			for _, p := range doc.Packages {
				if strings.HasSuffix(p.Name, ".yaml") {
					cfgpkg = &p
				}
			}

		default:
			continue
		}

		// The control section (and its pin) precedes the SBOM in the data
		// section, so by the time the SBOM is found the pin has been seen.
		if cfg.Package.Name != "" && pkginfo.Name != "" && len(cfgpkg.ExternalRefs) > 0 {
			return cfg, pkginfo, cfgpkg, pin, nil
		}
	}
	// unreachable
}

func diffAPKs(old, new string) error {
	oldh, newh := sha256.New(), sha256.New()
	oldf, err := os.Open(old) // #nosec G304 - User-specified APK package for comparison
	if err != nil {
		return fmt.Errorf("failed to open old APK %s: %w", old, err)
	}
	defer oldf.Close()
	oldgr, err := gzip.NewReader(io.TeeReader(oldf, oldh))
	if err != nil {
		return fmt.Errorf("failed to create gzip reader for old APK %s: %w", old, err)
	}
	defer oldgr.Close()
	oldm, err := filemap(tar.NewReader(oldgr))
	if err != nil {
		return fmt.Errorf("failed to create file map for old APK %s: %w", old, err)
	}

	newf, err := os.Open(new) // #nosec G304 - User-specified APK package for comparison
	if err != nil {
		return fmt.Errorf("failed to open new APK %s: %w", new, err)
	}
	defer newf.Close()
	newgr, err := gzip.NewReader(io.TeeReader(newf, newh))
	if err != nil {
		return fmt.Errorf("failed to create gzip reader for old APK %s: %w", old, err)
	}
	defer oldgr.Close()
	newm, err := filemap(tar.NewReader(newgr))
	if err != nil {
		return fmt.Errorf("failed to create file map for new APK %s: %w", new, err)
	}

	var errs []error
	for k, o := range oldm {
		if n, ok := newm[k]; !ok {
			errs = append(errs, fmt.Errorf("removed: %s", k))
		} else if o != n {
			errs = append(errs, fmt.Errorf("changed: %s: digests %s -> %s", k, o.digest, n.digest))
			if o.contents != n.contents {
				errs = append(errs, fmt.Errorf("contents diff: %s (-old,new):\n%s", k, cmp.Diff(o.contents, n.contents)))
			}
		}
	}
	for k := range newm {
		if _, ok := oldm[k]; !ok {
			errs = append(errs, fmt.Errorf("added: %s", k))
		}
	}

	oldd, newd := fmt.Sprintf("%x", oldh.Sum(nil)), fmt.Sprintf("%x", newh.Sum(nil))
	if oldd != newd {
		errs = append(errs, fmt.Errorf("APK digest diff: %s -> %s", oldd, newd))
	}

	return errors.Join(errs...)
}

type entry struct{ digest, contents string }

// Some files should especially not have diffs, and so we want to surface those changes even more prominently.
// Other paths which may have a diff will just be shown as digest changes, and users should inspect those diffs manually.
func isImportantPath(path string) bool {
	switch path {
	case ".PKGINFO", ".melange.yaml", ".source.sha256":
		return true
	}
	return strings.HasPrefix(path, "var/lib/db/sbom/")
}

func filemap(tr *tar.Reader) (map[string]entry, error) {
	m := make(map[string]entry)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return m, nil
		} else if err != nil {
			return nil, fmt.Errorf("failed to read tar header: %w", err)
		}
		h := sha256.New()
		var w io.Writer = h
		var buf bytes.Buffer
		if isImportantPath(hdr.Name) {
			w = io.MultiWriter(w, &buf)
		}
		if _, err := io.Copy(w, tr); err != nil {
			return nil, fmt.Errorf("failed to read tar entry %s: %w", hdr.Name, err)
		}
		entry := entry{digest: fmt.Sprintf("%x", h.Sum(nil))}
		if isImportantPath(hdr.Name) {
			entry.contents = buf.String()
		}
		m[hdr.Name] = entry
	}
}
