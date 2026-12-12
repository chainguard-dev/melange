// Copyright 2022 Chainguard, Inc.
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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"text/template"
	"time"

	apkofs "chainguard.dev/apko/pkg/apk/fs"
	apko_types "chainguard.dev/apko/pkg/build/types"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/pgzip"

	"chainguard.dev/melange/pkg/config"
	"chainguard.dev/melange/pkg/sca"
	"chainguard.dev/melange/pkg/sign"
	"chainguard.dev/melange/pkg/tarball"

	"github.com/chainguard-dev/clog"
	"github.com/psanford/memfs"
	"go.opentelemetry.io/otel"
	"gopkg.in/yaml.v3"
)

// pgzip's default is GOMAXPROCS(0)
//
// This is fine for single builds, but we will starve CPU for larger builds.
// 8 is our max because modern laptops tend to have ~8 performance cores, and
// large CI machines tend to have ~64 cores.
//
// This gives us near 100% utility on workstations, allows us to do ~8
// concurrent builds on giant machines, and uses only 1 core on tiny machines.
var pgzipThreads = min(runtime.GOMAXPROCS(0), 8)

type PackageBuild struct {
	Build         *Build
	Origin        *config.Package
	PackageName   string
	OriginName    string
	InstalledSize int64
	DataHash      string
	OutDir        string
	Dependencies  config.Dependencies
	Arch          string
	Options       *config.PackageOption
	Scriptlets    *config.Scriptlets
	Description   string
	URL           string
	Commit        string

	// sourceCompanion marks the -source companion, which is not analysed
	// for dependencies, so it records no discarded ones either.
	sourceCompanion bool
}

func pkgFromSub(sub *config.Subpackage) *config.Package {
	return &config.Package{
		Name:         sub.Name,
		Dependencies: sub.Dependencies,
		Options:      sub.Options,
		Scriptlets:   sub.Scriptlets,
		Description:  sub.Description,
		Annotations:  sub.Annotations,
		URL:          sub.URL,
		Commit:       sub.Commit,
	}
}

// encodeConfiguration renders the resolved configuration as every APK carries
// it in .melange.yaml, and as the -source companion carries it as
// <origin>.yaml: the two are byte for byte the same document.
func encodeConfiguration(cfg *config.Configuration) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2) // To align with `yam` a little better.
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (b *Build) Emit(ctx context.Context, pkg *config.Package) error {
	return b.emitTo(ctx, pkg, b.OutDir, false)
}

// emitTo writes pkg's APK beneath outDir/<arch>. The -source companion may be
// routed to a directory of its own, so it can be published to its own repo.
func (b *Build) emitTo(ctx context.Context, pkg *config.Package, outDir string, sourceCompanion bool) error {
	b.End = time.Now()
	pc := PackageBuild{
		Build:        b,
		Origin:       &b.Configuration.Package,
		PackageName:  pkg.Name,
		OriginName:   pkg.Name,
		OutDir:       filepath.Join(outDir, b.Arch.ToAPK()),
		Dependencies: pkg.Dependencies,
		Arch:         b.Arch.ToAPK(),
		Options:      pkg.Options,
		Scriptlets:   pkg.Scriptlets,
		Description:  pkg.Description,
		URL:          pkg.URL,
		Commit:       pkg.Commit,

		sourceCompanion: sourceCompanion,
	}

	if !b.StripOriginName {
		pc.OriginName = pc.Origin.Name
	}

	return pc.EmitPackage(ctx)
}

// AppendBuildLog will create or append a list of packages that were built by melange build
func (pc *PackageBuild) AppendBuildLog(dir string) error {
	if !pc.Build.CreateBuildLog {
		return nil
	}

	f, err := os.OpenFile(filepath.Join(dir, "packages.log"), // #nosec G304 - Writing to build output directory
		os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	// separate with pipe so it is easy to parse
	if _, err = fmt.Fprintf(f, "%s|%s|%s|%s-r%d\n", pc.Arch, pc.OriginName, pc.PackageName, pc.Origin.Version, pc.Origin.Epoch); err != nil {
		return err
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to close package info file: %w", err)
	}
	return nil
}

func (pc *PackageBuild) Identity() string {
	return fmt.Sprintf("%s-%s-r%d", pc.PackageName, pc.Origin.Version, pc.Origin.Epoch)
}

func (pc *PackageBuild) Filename() string {
	return fmt.Sprintf("%s/%s.apk", pc.OutDir, pc.Identity())
}

func (pc *PackageBuild) ProvenanceFilename() string {
	return fmt.Sprintf("%s/%s.attest.tar.gz", pc.OutDir, pc.Identity())
}

func (pc *PackageBuild) WorkspaceSubdir() string {
	return filepath.Join(pc.Build.WorkspaceDir, melangeOutputDirName, pc.PackageName)
}

var controlTemplate = `# Generated by melange
pkgname = {{.PackageName}}
pkgver = {{.Origin.Version}}-r{{.Origin.Epoch}}
arch = {{.Arch}}
size = {{.InstalledSize}}
origin = {{.OriginName}}
pkgdesc = {{.Description}}
url = {{.URL}}
commit = {{.Commit}}
{{- if .Build.Namespace }}
maintainer = {{.Build.Namespace}}
{{- end }}
{{- if ne .Build.SourceDateEpoch.Unix 0 }}
builddate = {{ .Build.SourceDateEpoch.Unix }}
{{- end}}
{{- range $copyright := .Origin.Copyright }}
license = {{ $copyright.License }}
{{- end }}
{{- range $dep := .Dependencies.Runtime }}
depend = {{ $dep }}
{{- end }}
{{- range $dep := .Dependencies.Provides }}
provides = {{ $dep }}
{{- end }}
{{- range $dep := .Dependencies.Replaces }}
replaces = {{ $dep }}
{{- end }}
{{- range $dep := .Dependencies.Vendored }}
# vendored = {{ $dep }}
{{- end }}
{{- range $dep := .Dependencies.Discarded }}
# discarded = {{ $dep }}
{{- end }}
{{- if .Dependencies.ProviderPriority }}
provider_priority = {{ .Dependencies.ProviderPriority }}
{{- end }}
{{- if .Dependencies.ReplacesPriority }}
replaces_priority = {{ .Dependencies.ReplacesPriority }}
{{- end }}
{{- if .Scriptlets}}{{ if .Scriptlets.Trigger.Paths }}
triggers = {{ range $item := .Scriptlets.Trigger.Paths }}{{ $item }} {{ end }}
{{- end }}{{ end }}
datahash = {{.DataHash}}
`

func (pc *PackageBuild) GenerateControlData(w io.Writer) error {
	tmpl := template.New("control")
	return template.Must(tmpl.Parse(controlTemplate)).Execute(w, pc)
}

func (pc *PackageBuild) generateControlSection(ctx context.Context) ([]byte, error) {
	tarctx, err := tarball.NewContext(
		tarball.WithSourceDateEpoch(pc.Build.SourceDateEpoch),
		tarball.WithOverrideUIDGID(0, 0),
		tarball.WithOverrideUname("root"),
		tarball.WithOverrideGname("root"),
		tarball.WithSkipClose(true),
	)
	if err != nil {
		return nil, fmt.Errorf("unable to build tarball context: %w", err)
	}

	var controlBuf bytes.Buffer
	if err := pc.GenerateControlData(&controlBuf); err != nil {
		return nil, fmt.Errorf("unable to process control template: %w", err)
	}

	fsys := memfs.New()
	if err := fsys.WriteFile(".PKGINFO", controlBuf.Bytes(), 0o644); err != nil {
		return nil, fmt.Errorf("unable to build control FS: %w", err)
	}

	melangeYAML, err := encodeConfiguration(pc.Build.recordedConfiguration())
	if err != nil {
		return nil, fmt.Errorf("marshalling config: %w", err)
	}
	if err := fsys.WriteFile(".melange.yaml", melangeYAML, 0o644); err != nil {
		return nil, fmt.Errorf("writing .melange.yaml: %w", err)
	}

	// The configuration names the files the build was given, patches among
	// them, but naming them is not the same as providing them. The complete
	// corresponding source travels as the <origin>-source companion package;
	// this manifest of that package's contents, in every APK the build emits,
	// is what ties the binaries to it.
	if m := pc.Build.sourceManifest; m != nil {
		if err := fsys.WriteFile(sourceManifestName, m, 0o644); err != nil {
			return nil, fmt.Errorf("writing %s: %w", sourceManifestName, err)
		}
	}

	if scriptlets := pc.Scriptlets; scriptlets != nil {
		if scriptlets.Trigger.Script != "" {
			// #nosec G306 -- scriptlets must be executable
			if err := fsys.WriteFile(".trigger", []byte(scriptlets.Trigger.Script), 0o755); err != nil {
				return nil, fmt.Errorf("unable to build control FS: %w", err)
			}
		}

		if scriptlets.PreInstall != "" {
			// #nosec G306 -- scriptlets must be executable
			if err := fsys.WriteFile(".pre-install", []byte(scriptlets.PreInstall), 0o755); err != nil {
				return nil, fmt.Errorf("unable to build control FS: %w", err)
			}
		}

		if scriptlets.PostInstall != "" {
			// #nosec G306 -- scriptlets must be executable
			if err := fsys.WriteFile(".post-install", []byte(scriptlets.PostInstall), 0o755); err != nil {
				return nil, fmt.Errorf("unable to build control FS: %w", err)
			}
		}

		if scriptlets.PreDeinstall != "" {
			// #nosec G306 -- scriptlets must be executable
			if err := fsys.WriteFile(".pre-deinstall", []byte(scriptlets.PreDeinstall), 0o755); err != nil {
				return nil, fmt.Errorf("unable to build control FS: %w", err)
			}
		}

		if scriptlets.PostDeinstall != "" {
			// #nosec G306 -- scriptlets must be executable
			if err := fsys.WriteFile(".post-deinstall", []byte(scriptlets.PostDeinstall), 0o755); err != nil {
				return nil, fmt.Errorf("unable to build control FS: %w", err)
			}
		}

		if scriptlets.PreUpgrade != "" {
			// #nosec G306 -- scriptlets must be executable
			if err := fsys.WriteFile(".pre-upgrade", []byte(scriptlets.PreUpgrade), 0o755); err != nil {
				return nil, fmt.Errorf("unable to build control FS: %w", err)
			}
		}

		if scriptlets.PostUpgrade != "" {
			// #nosec G306 -- scriptlets must be executable
			if err := fsys.WriteFile(".post-upgrade", []byte(scriptlets.PostUpgrade), 0o755); err != nil {
				return nil, fmt.Errorf("unable to build control FS: %w", err)
			}
		}
	}

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)

	if err := tarctx.WriteTar(ctx, zw, fsys, fsys); err != nil {
		return nil, fmt.Errorf("unable to write control tarball: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("flushing control section gzip: %w", err)
	}

	return buf.Bytes(), nil
}

// discardedDeps returns the runtime dependencies that SCA generated and
// no-depends left out, minus the ones the package provides or vendors itself
// and the ones its configuration declares by the same name. A declared
// package name that would pull in one of them can't be resolved during the
// build, so those stay in the list.
func discardedDeps(discarded, vendored []string, deps config.Dependencies) []string {
	out := removeSelfProvidedDeps(discarded, vendored)
	out = removeSelfProvidedDeps(out, deps.Provides)
	out = slices.DeleteFunc(out, func(d string) bool {
		return slices.Contains(deps.Runtime, d)
	})
	return slices.Compact(slices.Sorted(slices.Values(out)))
}

// removeSelfProvidedDeps removes dependencies which are provided by the package itself.
func removeSelfProvidedDeps(runtimeDeps, providedDeps []string) []string {
	providedDepsMap := map[string]bool{}

	for _, versionedDep := range providedDeps {
		dep, _, _ := strings.Cut(versionedDep, "=")
		providedDepsMap[dep] = true
	}

	newRuntimeDeps := []string{}
	for _, dep := range runtimeDeps {
		if strings.HasPrefix(dep, "so-ver:") {
			// so-ver: dependencies will always have
			// explicit versioning.  We need to strip it
			// out.
			dep, _, _ = strings.Cut(dep, ">=")
		}
		_, ok := providedDepsMap[dep]
		if ok {
			continue
		}

		newRuntimeDeps = append(newRuntimeDeps, dep)
	}

	return newRuntimeDeps
}

func (pc *PackageBuild) GenerateDependencies(ctx context.Context, hdl sca.SCAHandle) error {
	log := clog.FromContext(ctx)
	generated := config.Dependencies{}

	if err := sca.Analyze(ctx, hdl, &generated); err != nil {
		return fmt.Errorf("analyzing package: %w", err)
	}

	if pc.Build.DependencyLog != "" {
		log.Info("writing dependency log")

		logFile, err := os.Create(fmt.Sprintf("%s.%s", pc.Build.DependencyLog, pc.Arch))
		if err != nil {
			log.Warnf("Unable to open dependency log: %v", err)
		}
		defer logFile.Close()

		je := json.NewEncoder(logFile)
		if err := je.Encode(&generated); err != nil {
			return err
		}
	}

	// Only consider vendored deps for self-provided generated runtime deps.
	// If a runtime dep is explicitly configured, assume we actually do need it.
	// This gives us an escape hatch in melange config in case there is a runtime
	// dep that we don't want to be satisfied by a vendored dep.
	unvendored := removeSelfProvidedDeps(generated.Runtime, generated.Vendored)

	pc.Dependencies.Runtime = append(pc.Dependencies.Runtime, unvendored...)
	pc.Dependencies.Runtime = slices.Compact(slices.Sorted(slices.Values(pc.Dependencies.Runtime)))

	pc.Dependencies.Provides = append(pc.Dependencies.Provides, generated.Provides...)
	pc.Dependencies.Provides = slices.Compact(slices.Sorted(slices.Values(pc.Dependencies.Provides)))

	pc.Dependencies.Runtime = removeSelfProvidedDeps(pc.Dependencies.Runtime, pc.Dependencies.Provides)

	// Sets .PKGINFO `# vendored = ...` comments; does not affect resolution.
	pc.Dependencies.Vendored = slices.Compact(slices.Sorted(slices.Values(generated.Vendored)))

	// Sets .PKGINFO `# discarded = ...` comments; does not affect resolution.
	if !pc.sourceCompanion {
		pc.Dependencies.Discarded = discardedDeps(generated.Discarded, generated.Vendored, pc.Dependencies)
	}

	pc.Dependencies.Summarize(ctx)

	return nil
}

func combine(out io.Writer, inputs ...io.Reader) error {
	for _, input := range inputs {
		if _, err := io.Copy(out, input); err != nil {
			return err
		}
	}

	return nil
}

// TODO(kaniini): generate APKv3 packages
func (pc *PackageBuild) calculateInstalledSize(fsys apkofs.FullFS) error {
	// a file with several hard links is counted once for the paths the data
	// section writes as links to it
	links, err := tarball.OpenDiskLinks(pc.WorkspaceSubdir())
	if err != nil {
		return err
	}
	defer links.Close()
	var targets tarball.LinkTargets

	if err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		fi, err := d.Info()
		if err != nil {
			return err
		}

		if fi.Mode().IsRegular() {
			inode, linked, err := links.Inode(path)
			if err != nil {
				return err
			}
			if linked {
				// the writer ignores errors listing xattrs too
				xattrs, _ := fsys.ListXattrs(path)
				if _, ok := targets.Target(inode, path, xattrs); ok {
					return nil
				}
			}
		}

		pc.InstalledSize += fi.Size()
		return nil
	}); err != nil {
		return fmt.Errorf("unable to preprocess package data: %w", err)
	}

	return nil
}

func (pc *PackageBuild) emitDataSection(ctx context.Context, fsys apkofs.FullFS, userinfofs apkofs.FullFS, remapUIDs map[int]int, remapGIDs map[int]int, w io.WriteSeeker) error {
	log := clog.FromContext(ctx)
	tarctx, err := tarball.NewContext(
		tarball.WithSourceDateEpoch(pc.Build.SourceDateEpoch),
		tarball.WithRemapUIDs(remapUIDs),
		tarball.WithRemapGIDs(remapGIDs),
		tarball.WithUseChecksums(true),
		tarball.WithDiskDir(pc.WorkspaceSubdir()),
	)
	if err != nil {
		return fmt.Errorf("unable to build tarball context: %w", err)
	}

	digest := sha256.New()
	mw := io.MultiWriter(digest, w)
	zw := pgzip.NewWriter(mw)
	if err := zw.SetConcurrency(1<<20, pgzipThreads); err != nil {
		return fmt.Errorf("tried to set pgzip concurrency to %d: %w", pgzipThreads, err)
	}

	if err := tarctx.WriteTar(ctx, zw, fsys, userinfofs); err != nil {
		return fmt.Errorf("unable to write data tarball: %w", err)
	}

	if err := zw.Close(); err != nil {
		return fmt.Errorf("flushing data section gzip: %w", err)
	}

	pc.DataHash = hex.EncodeToString(digest.Sum(nil))
	log.Infof("  data.tar.gz digest: %s", pc.DataHash)

	if _, err := w.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("unable to rewind data tarball: %w", err)
	}

	return nil
}

func (pc *PackageBuild) generateProvenanceData(ctx context.Context) ([]byte, error) {
	tarctx, err := tarball.NewContext(
		tarball.WithSourceDateEpoch(pc.Build.SourceDateEpoch),
		tarball.WithOverrideUIDGID(0, 0),
		tarball.WithOverrideUname("root"),
		tarball.WithOverrideGname("root"),
		tarball.WithSkipClose(true),
	)
	if err != nil {
		return nil, fmt.Errorf("unable to build tarball context: %w", err)
	}

	fsys := memfs.New()

	slsaData, err := pc.generateSLSA()
	if err != nil {
		return nil, fmt.Errorf("unable to generate SLSA provenance: %w", err)
	}

	// https://slsa.dev/spec/v1.1/distributing-provenance#relationship-between-releases-and-attestations
	if err := fsys.WriteFile(fmt.Sprintf("%s.attestation", pc.Identity()), slsaData, 0o644); err != nil {
		return nil, fmt.Errorf("unable to build provenance FS: %w", err)
	}

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)

	if err := tarctx.WriteTar(ctx, zw, fsys, fsys); err != nil {
		return nil, fmt.Errorf("unable to write provenance tarball: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("flushing provenance gzip: %w", err)
	}

	return buf.Bytes(), nil
}

func (pc *PackageBuild) wantSignature() bool {
	return pc.Build.SigningKey != ""
}

func (pc *PackageBuild) EmitPackage(ctx context.Context) error {
	log := clog.FromContext(ctx)
	ctx, span := otel.Tracer("melange").Start(ctx, "EmitPackage")
	defer span.End()

	err := os.MkdirAll(pc.WorkspaceSubdir(), 0o755)
	if err != nil {
		return fmt.Errorf("unable to ensure workspace exists: %w", err)
	}

	log.Info("generating package " + pc.Identity())

	// filesystem for the data package
	fsys, err := apkofs.Sub(pc.Build.WorkspaceDirFS, filepath.Join(melangeOutputDirName, pc.PackageName))
	if err != nil {
		return fmt.Errorf("failed to return filesystem for workspace subtree: %w", err)
	}

	// provide the tar writer etc/passwd and etc/group of guest filesystem
	userinfofs := pc.Build.GuestFS

	hdl := &SCABuildInterface{
		PackageBuild: pc,
	}

	// generate so:/cmd: virtuals for the filesystem
	if err := pc.GenerateDependencies(ctx, hdl); err != nil {
		return fmt.Errorf("unable to build final dependencies set: %w", err)
	}

	// walk the filesystem to calculate the installed-size
	if err := pc.calculateInstalledSize(fsys); err != nil {
		return err
	}

	log.Infof("  installed-size: %d", pc.InstalledSize)

	// prepare data.tar.gz
	dataTarGz, err := os.CreateTemp("", "melange-data-*.tar.gz")
	if err != nil {
		return fmt.Errorf("unable to open temporary file for writing: %w", err)
	}
	defer dataTarGz.Close()
	defer os.Remove(dataTarGz.Name())

	// why remap UIDs and GIDs of build?
	// the build user is not intended to be exposed as an owner of the contents of the package.
	// in most cases, when build is used, it is meant to refer to root.
	// in some previous versions of melange, the ownership of all files was root/root 0/0 but
	// this meant that permissions changed inside the environment were not preserved.
	// by remapping permissions here, we are ensuring that files owned by the build user
	// will be owned as the correct owner of root, while also ensuring that permissions
	// when writing the tar can be preserved for users other than root.
	remapUIDs := make(map[int]int)
	remapGIDs := make(map[int]int)

	// extract the build user and build group from the apko environment
	var buildUser apko_types.User
	var buildGroup apko_types.Group

	for _, user := range pc.Build.Configuration.Environment.Accounts.Users {
		if user.UserName == "build" {
			buildUser = user
		}
	}

	for _, group := range pc.Build.Configuration.Environment.Accounts.Groups {
		if group.GroupName == "build" {
			buildGroup = group
		}
	}

	// we can directly remap here since 0 is the default
	// for unspecified int fields and remapping 0 to 0 is okay
	remapUIDs[int(buildUser.UID)] = 0
	remapGIDs[int(buildGroup.GID)] = 0

	if err := pc.emitDataSection(ctx, fsys, userinfofs, remapUIDs, remapGIDs, dataTarGz); err != nil {
		return err
	}

	controlSectionData, err := pc.generateControlSection(ctx)
	if err != nil {
		return err
	}

	combinedParts := []io.Reader{bytes.NewReader(controlSectionData), dataTarGz}

	if pc.wantSignature() {
		signatureData, err := sign.EmitSignature(pc.Signer(), controlSectionData, pc.Build.SourceDateEpoch)
		if err != nil {
			return fmt.Errorf("emitting signature: %w", err)
		}

		combinedParts = append([]io.Reader{bytes.NewReader(signatureData)}, combinedParts...)
	}

	// build the final tarball
	if err := os.MkdirAll(pc.OutDir, 0o755); err != nil {
		return fmt.Errorf("unable to create output directory: %w", err)
	}

	outFile, err := os.Create(pc.Filename())
	if err != nil {
		return fmt.Errorf("unable to create apk file: %w", err)
	}
	defer outFile.Close()

	if err := combine(outFile, combinedParts...); err != nil {
		return fmt.Errorf("unable to write apk file: %w", err)
	}

	log.Infof("wrote %s", outFile.Name())

	// Store signed provenance next to the emitted APK rather than inside of it
	// This ensures that APKs themselves are reproducible
	// SLSA's language also intimates at this approach (note the "alongside" language):
	// https://slsa.dev/spec/v1.1/distributing-provenance#where-attestations-are-published
	if pc.Build.GenerateProvenance {
		slsaTarGz, err := os.CreateTemp("", "melange-provenance-*.tar.gz")
		if err != nil {
			return fmt.Errorf("unable to open temporary file for writing: %w", err)
		}
		defer slsaTarGz.Close()
		defer os.Remove(slsaTarGz.Name())

		provenanceData, err := pc.generateProvenanceData(ctx)
		if err != nil {
			return fmt.Errorf("unable to generate provenance: %w", err)
		}

		provenanceFile, err := os.Create(pc.ProvenanceFilename())
		if err != nil {
			return fmt.Errorf("unable to create provenance file: %w", err)
		}

		combinedParts := []io.Reader{bytes.NewReader(provenanceData)}
		if pc.wantSignature() {
			signatureData, err := sign.EmitSignature(pc.Signer(), provenanceData, pc.Build.SourceDateEpoch)
			if err != nil {
				return fmt.Errorf("emitting signature: %w", err)
			}

			combinedParts = append([]io.Reader{bytes.NewReader(signatureData)}, combinedParts...)
		}

		if err := combine(provenanceFile, combinedParts...); err != nil {
			return fmt.Errorf("failed to write provenance file: %w", err)
		}

		log.Infof("wrote %s", provenanceFile.Name())
	}

	// add the package to the build log if requested
	if err := pc.AppendBuildLog(""); err != nil {
		log.Warnf("unable to append package log: %s", err)
	}

	return nil
}

func (pc *PackageBuild) Signer() sign.ApkSigner {
	return &sign.KeyApkSigner{
		KeyFile:       pc.Build.SigningKey,
		KeyPassphrase: pc.Build.SigningPassphrase,
	}
}
