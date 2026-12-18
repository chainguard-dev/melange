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

package sca

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"unicode"

	"chainguard.dev/apko/pkg/apk/apk"
	apkofs "chainguard.dev/apko/pkg/apk/fs"
	"github.com/chainguard-dev/clog"
	"github.com/chainguard-dev/go-pkgconfig"
	"golang.org/x/mod/semver"

	"chainguard.dev/melange/pkg/config"
)

// LibDirs is the list of library directories to search for shared objects.
// This is exported so that callers can append to it as needed.
var LibDirs = []string{"lib/", "usr/lib/", "lib64/", "usr/lib64/"}

// BinDirs is the list of binary directories to search for commands.
// This is exported so that callers can append to it as needed.
var BinDirs = []string{"bin/", "sbin/", "usr/bin/", "usr/sbin/"}

// SCAFS represents the minimum required filesystem accessors which are needed by
// the SCA engine.
type SCAFS interface {
	apkofs.ReadLinkFS

	Stat(name string) (fs.FileInfo, error)
}

// SCAHandle represents all of the state necessary to analyze a package.
type SCAHandle interface {
	// PackageName returns the name of the current package being analyzed.
	PackageName() string

	// RelativeNames returns the name of other packages related to the current
	// package being analyzed.
	RelativeNames() []string

	// Version returns the version and epoch of the package being analyzed.
	Version() string

	// FilesystemForRelative returns a usable filesystem representing the package
	// contents for a given package name.
	FilesystemForRelative(pkgName string) (SCAFS, error)

	// Filesystem returns a usable filesystem representing the current package.
	// It is equivalent to FilesystemForRelative(PackageName()).
	Filesystem() (SCAFS, error)

	// Options returns a config.PackageOption struct.
	Options() config.PackageOption

	// BaseDependencies returns the underlying set of declared dependencies before
	// the SCA engine runs.
	BaseDependencies() config.Dependencies

	// InstalledPackages returns a map [package name] => [package
	// version] for all build dependencies installed during build.
	InstalledPackages() map[string]string

	// PkgResolver returns the package resolver associated with
	// the current package/build being analyzed.
	PkgResolver() *apk.PkgResolver
}

// DependencyGenerator takes an SCAHandle, config.Dependencies pointer
// and a list of paths to be appended to LibDirs and returns findings
// based on analysis.
type DependencyGenerator func(context.Context, SCAHandle, *config.Dependencies, []string) error

func isInDir(path string, dirs []string) bool {
	mydir := filepath.Dir(path)
	for _, d := range dirs {
		// allow the /... suffix (i.e. "usr/...") to indicate recursive matching
		if prefix, ok := strings.CutSuffix(d, "/..."); ok {
			// Ensure we match the directory exactly or as a prefix followed by /
			// This prevents /dir matching /dirother
			if mydir == prefix || strings.HasPrefix(mydir, prefix+"/") {
				return true
			}
		} else if mydir == d || mydir+"/" == d {
			return true
		}
	}
	return false
}

// isHostProvidedLibrary returns true if the library is provided by the host
// system and should not be included in dependency or provides generation.
// These are typically NVIDIA libraries that are installed by the host driver.
func isHostProvidedLibrary(lib string) bool {
	hostLibs := []string{
		"libEGL_nvidia.so.1",
		"libGLESv1_CM_nvidia.so.1",
		"libGLESv2_nvidia.so.1",
		"libGLX_nvidia.so.1",
		"libcuda.so.1",
		"libcudadebugger.so.1",
		"libnvcuvid.so.1",
		"libnvidia-allocator.so.1",
		"libnvidia-cfg.so.1",
		"libnvidia-eglcore.so.1",
		"libnvidia-encode.so.1",
		"libnvidia-fbc.so.1",
		"libnvidia-glcore.so.1",
		"libnvidia-glsi.so.1",
		"libnvidia-glvkspirv.so.1",
		"libnvidia-gpucomp.so.1",
		"libnvidia-ml.so.1",
		"libnvidia-ngx.so.1",
		"libnvidia-nvvm.so.1",
		"libnvidia-opencl.so.1",
		"libnvidia-opticalflow.so.1",
		"libnvidia-pkcs11-openssl3.so.1",
		"libnvidia-pkcs11.so.1",
		"libnvidia-ptxjitcompiler.so.1",
		"libnvidia-rtcore.so.1",
		"libnvidia-tls.so.1",
		"libnvoptix.so.1",
	}

	return slices.Contains(hostLibs, lib)
}

// getLdSoConfDLibPaths will iterate over the files being installed by
// the package and all its subpackages, and for each configuration
// file found under /etc/ld.so.conf.d/ it will parse the file and add
// its contents to a string vector.  This vector will ultimately
// contain all extra paths that will be considered by ld when doing
// symbol resolution.
func getLdSoConfDLibPaths(ctx context.Context, hdl SCAHandle) ([]string, error) {
	var extraLibPaths []string
	targetPackageNames := hdl.RelativeNames()

	log := clog.FromContext(ctx)

	log.Info("scanning for ld.so.conf.d files...")

	for _, pkgName := range targetPackageNames {
		fsys, err := hdl.FilesystemForRelative(pkgName)
		if err != nil {
			return nil, err
		}

		if err := fs.WalkDir(fsys, "etc/ld.so.conf.d", func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return fs.SkipAll
				}
				return err
			}

			// We're only interested in files whose suffix is ".conf"
			if !strings.HasSuffix(path, ".conf") {
				return nil
			}

			fi, err := d.Info()
			if err != nil {
				return err
			}

			if !fi.Mode().IsRegular() {
				return nil
			}

			log.Infof("  found ld.so.conf.d file %s", path)

			fd, err := fsys.Open(path)
			if err != nil {
				return err
			}
			defer fd.Close()

			scanner := bufio.NewScanner(fd)
			for scanner.Scan() {
				line := scanner.Text()
				if line == "" || line[0] != '/' {
					continue
				}
				// Strip the initial slash since
				// LibDirs paths need to be relative.
				line = line[1:]
				log.Infof("    found extra lib path %s", line)
				extraLibPaths = append(extraLibPaths, line)
			}

			if err := scanner.Err(); err != nil {
				return err
			}

			return nil
		}); err != nil {
			return nil, err
		}
	}

	return extraLibPaths, nil
}

func generateCmdProviders(ctx context.Context, hdl SCAHandle, generated *config.Dependencies, extraLibDirs []string) error {
	log := clog.FromContext(ctx)

	log.Info("scanning for commands...")
	fsys, err := hdl.Filesystem()
	if err != nil {
		return err
	}

	if err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		fi, err := d.Info()
		if err != nil {
			return err
		}

		mode := fi.Mode()
		if !mode.IsRegular() {
			return nil
		}

		if mode.Perm()&0o555 == 0o555 {
			if isInDir(path, BinDirs) {
				basename := filepath.Base(path)
				log.Infof("  found command %s", path)
				generated.Provides = append(generated.Provides, fmt.Sprintf("cmd:%s=%s", basename, hdl.Version()))
			}
		}

		return nil
	}); err != nil {
		return err
	}

	return nil
}

// findInterpreter looks for the PT_INTERP header and extracts the interpreter so that it
// may be used as a dependency.
func findInterpreter(bin *elf.File) (string, error) {
	for _, prog := range bin.Progs {
		if prog.Type != elf.PT_INTERP {
			continue
		}

		reader := prog.Open()
		interpBuf, err := io.ReadAll(reader)
		if err != nil {
			return "", err
		}

		interpBuf = bytes.Trim(interpBuf, "\x00")
		return string(interpBuf), nil
	}

	return "", nil
}

// dereferenceCrossPackageSymlink attempts to dereference a symlink across multiple package
// directories.
func dereferenceCrossPackageSymlink(hdl SCAHandle, path string, extraLibDirs []string) (string, string, error) {
	targetPackageNames := hdl.RelativeNames()

	pkgFS, err := hdl.Filesystem()
	if err != nil {
		return "", "", err
	}

	realPath, err := pkgFS.Readlink(path)
	if err != nil {
		return "", "", err
	}

	realPath = filepath.Base(realPath)

	expandedLibDirs := append([]string{}, LibDirs...)
	expandedLibDirs = append(expandedLibDirs, extraLibDirs...)

	for _, pkgName := range targetPackageNames {
		baseFS, err := hdl.FilesystemForRelative(pkgName)
		if err != nil {
			return "", "", err
		}

		for _, libDir := range expandedLibDirs {
			testPath := filepath.Join(libDir, realPath)

			if _, err := baseFS.Stat(testPath); err == nil {
				return pkgName, testPath, nil
			}
		}
	}

	return "", "", nil
}

// determineShlibVersion tries to determine the exact version of the
// package that provides the shared library shlib.  It does that by:
//
// - Asking PkgResolver to calculate the list of packages that provide "so:shlib".
//
//   - Verifying if any package in that list matches what is currently
//     installed in the build environment.  The package can offer a
//     provided shared library whose version is equal or greater than
//     the one the build requires.
//
//   - Verifying if the matched package has a versioned shared library
//     "provides:".
//
// If all steps succeed, the package version is returned.
//
// If there is a match but the package doesn't currently offer a
// versioned shared library "provides:", then an empty version is
// returned.  We can't do versioned "depends:" unless there is a
// matching "provides:".
//
// If no match is found, then we assume that the shared library is
// vendored by the package being built.  In this case, we return an
// empty version string.
func determineShlibVersion(ctx context.Context, hdl SCAHandle, shlib string) (string, error) {
	log := clog.FromContext(ctx)

	// Feature flag to disable versioned shlib dependencies.
	if os.Getenv("MELANGE_VERSIONED_SHLIB_DEPENDS") == "" {
		return "", nil
	}

	if hdl.Options().NoVersionedShlibDeps {
		// This package does not care about versioned shlib
		// depends.
		return "", nil
	}

	// We don't version-depend or provide ld-linux-*.so, otherwise
	// we'd be required to rebuild all packages that link against
	// glibc whenever the latter is updated.
	if strings.HasPrefix(shlib, "ld-linux-x86-64.so") || strings.HasPrefix(shlib, "ld-linux-aarch64.so") {
		log.Debugf("Skipping %s", shlib)
		return "", nil
	}

	pkgResolver := hdl.PkgResolver()

	if pkgResolver == nil {
		// When we're invoked from "melange scan", there's no
		// package resolver available.  Just return an empty
		// version.
		log.Debugf("Package resolver is nil; returning an empty shlib version")
		return "", nil
	}

	// Obtain the list of packages that provide the shared
	// library.
	candidates, err := pkgResolver.ResolvePackage("so:"+shlib, map[*apk.RepositoryPackage]string{})
	if err != nil {
		if strings.Contains(err.Error(), "nothing provides") {
			// We can reach here if one of the
			// (sub)packages we're building provides a new
			// version of a shared library.  Since this
			// new (sub)package isn't present in the
			// current APKINDEX, ResolvePackage() won't be
			// able to find it.  However, we can return
			// the current version being built in this
			// case.
			return hdl.Version(), nil
		}

		// This is an unknown error, so we'd better return it.
		return "", err
	}

	// ResolvePackage will return *all* packages that provide
	// shlib, including those that have been obsoleted.  For that
	// reason, we need sort the list of candidates by build time,
	// making sure that we're always considering the newest ones.
	slices.SortFunc(candidates, func(p1 *apk.RepositoryPackage, p2 *apk.RepositoryPackage) int {
		return p2.BuildTime.Compare(p1.BuildTime)
	})

	// Obtain the list of packages currently installed in the
	// build environment.
	pkgVersionMap := hdl.InstalledPackages()

	for _, candidate := range candidates {
		log.Debugf("Verifying if package %s-%s (which provides shlib %s) is the one used to build the package", candidate.PackageName(), candidate.Version, shlib)

		// The version of the package that's installed in the
		// build environment.
		installedPackageVersionString, ok := pkgVersionMap[candidate.PackageName()]
		if !ok {
			// We don't have the candidate package in the
			// build environment.  That can happen
			// e.g. when multiple packages provide the
			// same shared library.
			//
			// Ideally we will see the correct package
			// later in the loop.
			continue
		}

		if installedPackageVersionString == "@CURRENT@" {
			// This is the package (or one of its
			// subpackages) being built.  Return the
			// current version as it is equal or greater
			// than the one currently in the index.
			return hdl.Version(), nil
		} else {
			// Convert the versions of the candidate and
			// installed packages to proper structures so
			// that we can compare them.
			candidateVersion, err := apk.ParseVersion(candidate.Version)
			if err != nil {
				return "", err
			}
			installedPackageVersion, err := apk.ParseVersion(installedPackageVersionString)
			if err != nil {
				return "", err
			}

			if apk.CompareVersions(candidateVersion, installedPackageVersion) < 0 {
				// The candidate package provides an
				// shlib that is versioned as older
				// than the one we have in our build
				// environment.
				return "", fmt.Errorf("could not find suitable package providing library so-ver:%s>=%s (found so-ver:%s=%s instead)", shlib, installedPackageVersionString, shlib, candidate.Version)
			}

			// Check if the package actually provides a
			// versioned shlib, otherwise we can't depend on it.
			if slices.ContainsFunc(candidate.Provides, func(provides string) bool {
				providedArtifact, providedVersion, found := strings.Cut(provides, "=")
				if !found {
					return false
				}

				if providedArtifact != "so-ver:"+shlib {
					return false
				}

				_, err := apk.ParseVersion(providedVersion)
				// If we're able to parse the version,
				// then it's a valid one.
				return err != nil
			}) {
				return installedPackageVersionString, nil
			}

			// The package (still) doesn't provide a
			// versioned shlib.  That's ok; just return an
			// empty version for now.
			return "", nil
		}
	}

	// If we're here, then one of the following scenarios happened:
	//
	// - The list of candidates is empty.  This happens when we're
	//   dealing with a vendored shared library that isn't
	//   provided by any of our packages.  Just return an empty
	//   version string.
	//
	// - There is a list of candidates, but none of them provides
	//   the version of shared library we're interested in.  This
	//   has been seen to happen when the package being built uses
	//   a vendored library that *is* provided by one of our
	//   packages, but the vendored version is higher than the
	//   non-vendored one.  This is also a case of vendorization,
	//   so we return an empty version string.
	return "", nil
}

func processSymlinkSo(ctx context.Context, hdl SCAHandle, path string, generated *config.Dependencies, extraLibDirs []string) error {
	log := clog.FromContext(ctx)
	if !strings.Contains(path, ".so") {
		return nil
	}

	targetPkg, realPath, err := dereferenceCrossPackageSymlink(hdl, path, extraLibDirs)
	if err != nil {
		return nil
	}

	targetFS, err := hdl.FilesystemForRelative(targetPkg)
	if err != nil {
		return nil
	}

	if realPath != "" {
		rawFile, err := targetFS.Open(realPath)
		if err != nil {
			return nil
		}
		defer rawFile.Close()

		seekableFile, ok := rawFile.(io.ReaderAt)
		if !ok {
			return nil
		}

		ef, err := elf.NewFile(seekableFile)
		if err != nil {
			return nil
		}
		defer ef.Close()

		sonames, err := ef.DynString(elf.DT_SONAME)
		// most likely SONAME is not set on this object
		if err != nil {
			log.Warnf("library %s lacks SONAME", path)
			return nil
		}

		for _, soname := range sonames {
			if isHostProvidedLibrary(soname) {
				continue
			}
			log.Infof("  found soname %s for %s", soname, path)

			generated.Runtime = append(generated.Runtime, fmt.Sprintf("so:%s", soname))

			shlibVer, err := determineShlibVersion(ctx, hdl, soname)
			if err != nil {
				return err
			}
			if shlibVer != "" {
				generated.Runtime = append(generated.Runtime, fmt.Sprintf("so-ver:%s>=%s", soname, shlibVer))
			}
		}
	}

	return nil
}

func generateSharedObjectNameDeps(ctx context.Context, hdl SCAHandle, generated *config.Dependencies, extraLibDirs []string) error {
	log := clog.FromContext(ctx)
	log.Infof("scanning for shared object dependencies...")

	fsys, err := hdl.Filesystem()
	if err != nil {
		return err
	}

	expandedLibDirs := append([]string{}, LibDirs...)
	expandedLibDirs = append(expandedLibDirs, extraLibDirs...)

	if err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		fi, err := d.Info()
		if err != nil {
			return err
		}

		mode := fi.Mode()

		// If it is a symlink, lets check and see if it is a library SONAME.
		isLink := mode.Type()&fs.ModeSymlink == fs.ModeSymlink

		if isLink {
			if err := processSymlinkSo(ctx, hdl, path, generated, extraLibDirs); err != nil {
				return err
			}
		}

		// If it is not a regular file, we are finished processing it.
		if !mode.IsRegular() && !isLink {
			return nil
		}

		basename := filepath.Base(path)

		// most likely a shell script instead of an ELF, so treat any
		// error as non-fatal.
		rawFile, err := fsys.Open(path)
		if err != nil {
			return nil
		}
		defer rawFile.Close()

		seekableFile, ok := rawFile.(io.ReaderAt)
		if !ok {
			return nil
		}

		ef, err := elf.NewFile(seekableFile)
		if err != nil {
			return nil
		}
		defer ef.Close()

		interp, err := findInterpreter(ef)
		if err != nil {
			return err
		}
		if interp != "" {
			log.Infof("interpreter for %s => %s", basename, interp)

			// musl interpreter is a symlink back to itself, so we want to use the non-symlink name as
			// the dependency.
			interpName := fmt.Sprintf("so:%s", filepath.Base(interp))
			interpName = strings.ReplaceAll(interpName, "so:ld-musl", "so:libc.musl")
			generated.Runtime = append(generated.Runtime, interpName)
		}

		libs, err := ef.ImportedLibraries()
		if err != nil {
			log.Warnf("WTF: ImportedLibraries() returned error: %v", err)
			return nil
		}

		for _, lib := range libs {
			// These are dangling libraries, which must come from the host
			if isHostProvidedLibrary(lib) {
				continue
			}
			if strings.Contains(lib, ".so.") {
				log.Infof("  found lib %s for %s", lib, path)
				generated.Runtime = append(generated.Runtime, fmt.Sprintf("so:%s", lib))

				shlibVer, err := determineShlibVersion(ctx, hdl, lib)
				if err != nil {
					return err
				}
				if shlibVer != "" {
					generated.Runtime = append(generated.Runtime, fmt.Sprintf("so-ver:%s>=%s", lib, shlibVer))
				}
			}
		}

		// An executable program should never have a SONAME, but apparently binaries built
		// with some versions of jlink do.  Thus, if an interpreter is set (meaning it is an
		// executable program), we do not scan the object for SONAMEs.
		//
		// Unfortunately, some shared objects are intentionally also executables.
		//
		// For example:
		// - libc has an PT_INTERP set on itself to make `/lib/libc.so.6 --about` work.
		// - libcap does this to make `/usr/lib/libcap.so.2 --summary` work.
		//
		// See https://stackoverflow.com/a/68339111/14760867 for some more context.
		//
		// As a rough heuristic, we assume that if the filename contains ".so.",
		// it is meant to be used as a shared object.
		if interp == "" || strings.Contains(basename, ".so.") || strings.HasSuffix(basename, ".so") {
			sonames, err := ef.DynString(elf.DT_SONAME)
			// most likely SONAME is not set on this object
			if err != nil {
				log.Warnf("library %s lacks SONAME", path)
				return nil
			}

			for _, soname := range sonames {
				// Packages should not provide these shared objects because they
				// will conflict with the driver injected by the host.
				if isHostProvidedLibrary(soname) {
					continue
				}

				libver := sonameLibver(soname)

				if isInDir(path, expandedLibDirs) {
					generated.Provides = append(generated.Provides, fmt.Sprintf("so:%s=%s", soname, libver))
					generated.Provides = append(generated.Provides, fmt.Sprintf("so-ver:%s=%s", soname, hdl.Version()))
				} else {
					generated.Vendored = append(generated.Vendored, fmt.Sprintf("so:%s=%s", soname, libver))
					generated.Vendored = append(generated.Vendored, fmt.Sprintf("so-ver:%s=%s", soname, hdl.Version()))
				}
			}
		}

		// post-quantum algorithms and protocols that a non-FIPS Rust binary
		// implements with the crates that it links
		pqc, err := rustPQC(ef)
		if err != nil {
			log.Warnf("not checking %s for post-quantum cryptography: %v", path, err)
		}
		if len(pqc) > 0 {
			log.Infof("  found post-quantum cryptography in %s: %s", path, strings.Join(pqc, " "))
			generated.Runtime = append(generated.Runtime, pqc...)
		}

		// check if it is a go binary
		buildinfo, err := buildinfo.Read(seekableFile)
		if err != nil {
			return nil
		}
		var dlopen, fipscrypto bool
		libcrypto := "so:libcrypto.so.3"
		for _, setting := range buildinfo.Settings {
			// go-msft-1.26 imlements dlopen with cgo
			if setting.Key == "CGO_ENABLED" && setting.Value == "1" {
				dlopen = true
			}
			// go-msft-1.27 implements dlopen with nocgo
			if setting.Key == "chainguard_cryptographic_module" && setting.Value == "openssl+geomys" {
				dlopen = true
				fipscrypto = true
			}
			if setting.Key == "microsoft_systemcrypto" && setting.Value == "1" {
				fipscrypto = true
			}
			if setting.Key == "chainguard_go_package" && goSupportsLibcrypto4(setting.Value) {
				libcrypto = "so:libcrypto.so.4"
			}
			if setting.Key == "microsoft_toolset_version" && msftToolsetSupportsLibcrypto4(setting.Value) {
				libcrypto = "so:libcrypto.so.4"
			}
		}
		// strong indication of go with openssl compiled binary, will dlopen the below at runtime
		if dlopen && fipscrypto {
			generated.Runtime = append(generated.Runtime, "openssl-config-fipshardened")
			generated.Runtime = append(generated.Runtime, libcrypto)
		}
		// the validated Go Cryptographic Module, by default or as a fallback
		generated.Runtime = append(generated.Runtime, goCMVPPackages(buildinfo.Settings)...)

		// post-quantum algorithms and protocols that a non-FIPS binary
		// implements with crypto/mlkem, crypto/mldsa and crypto/tls
		if goVersion, ok := goPQCToolchain(buildinfo); ok {
			funcs, pkgs := goPQCNames()
			linked, err := goLinked(ef, funcs, pkgs)
			if err != nil {
				log.Warnf("not checking %s for post-quantum cryptography: %v", path, err)
			}
			if pqc := goPQCPackages(goVersion, linked); len(pqc) > 0 {
				log.Infof("  found post-quantum cryptography in %s: %s", path, strings.Join(pqc, " "))
				generated.Runtime = append(generated.Runtime, pqc...)
			}
		}

		return nil
	}); err != nil {
		return err
	}

	return nil
}

// goCMVPPackages returns the NIST-* packages for the validated Go
// Cryptographic Module that a binary is built with.
//
// Only a Chainguard FIPS toolchain gets any: it stamps
// chainguard_cryptographic_module, which stands for a repository that has the
// NIST-* packages. go-geomys builds with "geomys", and go-msft with
// "openssl+geomys" for its fallback when OpenSSL is not used.
//
//   - GOFIPS140=v1.0.0-c2097c7c is CMVP #5247. It meets ESV #E318 only when
//     the toolchain hardens it to seed from the CPU jitter entropy source,
//     which it records as chainguard_entropy_source.
//   - GOFIPS140=v1.26.0-cd900eea is CMVP #5581. It always seeds from the CPU
//     jitter entropy source, ESV #E318.
func goCMVPPackages(settings []debug.BuildSetting) []string {
	var module, entropy, gofips140 string
	for _, setting := range settings {
		switch setting.Key {
		case "chainguard_cryptographic_module":
			module = setting.Value
		case "chainguard_entropy_source":
			entropy = setting.Value
		case "GOFIPS140":
			gofips140 = setting.Value
		}
	}
	geomys := []string{"openssl+geomys", "geomys"}
	if !slices.Contains(geomys, module) {
		return nil
	}
	switch gofips140 {
	case "v1.0.0-c2097c7c":
		if slices.Contains(geomys, entropy) {
			return []string{"NIST-CMVP-5247", "NIST-ESV-318"}
		}
	case "v1.26.0-cd900eea":
		return []string{"NIST-CMVP-5581", "NIST-ESV-318"}
	}
	return nil
}

// go-msft-1.27 gained the libcrypto.so.4 ABI in 1.27.1.2-r1; all later
// streams have it.
var (
	goMsftLibcrypto4Stream = mustParseVersion("1.27")
	minGoMsftLibcrypto4    = mustParseVersion("1.27.1.2-r1")
)

func mustParseVersion(v string) apk.Version {
	ver, err := apk.ParseVersion(v)
	if err != nil {
		panic(err)
	}
	return ver
}

// goSupportsLibcrypto4 reports whether the go toolchain recorded in the
// chainguard_go_package build setting (formatted as
// <package-name>-<package-full-version>, e.g. go-msft-1.27-1.27.1.2-r1)
// supports the libcrypto.so.4 ABI.
func goSupportsLibcrypto4(goPackage string) bool {
	rest, ok := strings.CutPrefix(goPackage, "go-msft-")
	if !ok {
		return false
	}
	// rest is <stream>-<full-version>, e.g. 1.27-1.27.1.2-r1
	stream, fullVersion, ok := strings.Cut(rest, "-")
	if !ok {
		return false
	}
	streamVer, err := apk.ParseVersion(stream)
	if err != nil {
		return false
	}
	switch c := apk.CompareVersions(streamVer, goMsftLibcrypto4Stream); {
	case c > 0:
		return true
	case c < 0:
		return false
	}
	ver, err := apk.ParseVersion(fullVersion)
	if err != nil {
		return false
	}
	return apk.CompareVersions(ver, minGoMsftLibcrypto4) >= 0
}

// 1.26.9 is the first go-msft-1.26 toolset version where every Chainguard
// build carries the libcrypto.so.4 backport. The backport landed in
// 1.26.8.1-r2, but microsoft_toolset_version can't tell 1.26.8.1-r1 from -r2
// (both report go1.26.8-microsoft), so 1.26.8 binaries keep libcrypto.so.3.
// That's safe at runtime: the backport probes libcrypto.so.4 first and falls
// back to libcrypto.so.3.
//
// microsoft_toolset_version is emitted by upstream microsoft/go too, while the
// libcrypto.so.4 support in 1.26 is a Chainguard backport. A prebuilt upstream
// Microsoft Go 1.26.9+ FIPS binary vendored into a package would therefore be
// tagged libcrypto.so.4 even though it only loads libcrypto.so.3.
var (
	goMsft126Stream        = mustParseVersion("1.26")
	minGoMsft126Libcrypto4 = mustParseVersion("1.26.9")
)

// msftToolsetSupportsLibcrypto4 reports whether the go toolchain recorded in
// the microsoft_toolset_version build setting (e.g. go1.26.9-microsoft)
// supports the libcrypto.so.4 ABI. Only the 1.26 stream is handled here;
// 1.27 and later are detected via chainguard_go_package instead.
func msftToolsetSupportsLibcrypto4(toolset string) bool {
	rest, ok := strings.CutPrefix(toolset, "go")
	if !ok {
		return false
	}
	version, _, _ := strings.Cut(rest, "-")
	major, minor, ok := strings.Cut(version, ".")
	if !ok {
		return false
	}
	minor, _, _ = strings.Cut(minor, ".")
	streamVer, err := apk.ParseVersion(major + "." + minor)
	if err != nil || apk.CompareVersions(streamVer, goMsft126Stream) != 0 {
		return false
	}
	ver, err := apk.ParseVersion(version)
	if err != nil {
		return false
	}
	return apk.CompareVersions(ver, minGoMsft126Libcrypto4) >= 0
}

// goPQCRule says which wolfi-dev/os PQC-* indicator packages a Go binary
// depends on for the post-quantum cryptography of the standard library that
// it links.
type goPQCRule struct {
	// uses names functions of the standard library. The rule applies to a
	// binary that links any one of them.
	uses []string
	// unless names a package of the standard library that refers to uses
	// whether or not the program runs them. The rule does not apply to a
	// binary that links any function of that package.
	unless string
	// since is the first Go release that the rule applies to.
	since string
	// packages are the PQC-* packages for what such a binary implements.
	packages []string
}

// A binary is judged by the functions that it links, not by the packages that
// it imports: everything that imports net/http imports crypto/tls and
// crypto/x509 with it and, from Go 1.26, crypto/hpke.
//
// All of these are exported functions, so the Go compatibility promise keeps
// their names. None is a method. If a program looks methods up by name through
// reflection, as text/template does, the linker keeps every exported method of
// every type that reaches an interface, whether or not anything calls it.
var (
	// goMLKEMFuncs generate an ML-KEM key.
	goMLKEMFuncs = []string{
		"crypto/mlkem.GenerateKey768",
		"crypto/mlkem.GenerateKey1024",
	}

	// goMLKEMKeyFuncs make an ML-KEM key from its seed or encoding. With
	// goMLKEMFuncs, they are the only source of a key.
	goMLKEMKeyFuncs = []string{
		"crypto/mlkem.NewDecapsulationKey768",
		"crypto/mlkem.NewDecapsulationKey1024",
		"crypto/mlkem.NewEncapsulationKey768",
		"crypto/mlkem.NewEncapsulationKey1024",
	}

	// goHPKEMLKEMFuncs return the KEMs of crypto/hpke that run ML-KEM, alone
	// or in a hybrid, and wrap ML-KEM keys for them.
	goHPKEMLKEMFuncs = []string{
		"crypto/hpke.MLKEM768",
		"crypto/hpke.MLKEM1024",
		"crypto/hpke.MLKEM768X25519",
		"crypto/hpke.MLKEM768P256",
		"crypto/hpke.MLKEM1024P384",
		"crypto/hpke.NewMLKEMPrivateKey",
		"crypto/hpke.NewMLKEMPublicKey",
		"crypto/hpke.NewHybridPrivateKey",
		"crypto/hpke.NewHybridPublicKey",
	}

	// goMLDSAFuncs generate an ML-DSA key and verify a signature.
	goMLDSAFuncs = []string{
		"crypto/mldsa.GenerateKey",
		"crypto/mldsa.Verify",
	}

	// goMLDSAKeyFuncs make an ML-DSA key from its seed or encoding. With
	// goMLDSAFuncs, they are the only source of a key.
	goMLDSAKeyFuncs = []string{
		"crypto/mldsa.NewPrivateKey",
		"crypto/mldsa.NewPublicKey",
	}

	// goTLSFuncs make the connections that TLS and QUIC handshake on. The
	// server of net/http makes one for each plain connection too, to offer it
	// to the HTTP/2 server, so a binary that serves HTTP counts whether or
	// not it ever serves TLS: the linker keeps the handshake either way.
	goTLSFuncs = []string{
		"crypto/tls.Client",
		"crypto/tls.Server",
		"crypto/tls.QUICClient",
		"crypto/tls.QUICServer",
	}
)

// goPQCRules follows the Go release notes, https://go.dev/doc/go1.24 and
// later:
//
//   - Go 1.24: "The new crypto/mlkem package implements ML-KEM-768 and
//     ML-KEM-1024", which is FIPS 203. In crypto/tls, "the new post-quantum
//     X25519MLKEM768 key exchange mechanism is now supported and is enabled
//     by default": one of the three hybrid groups of RFC 10024, none of
//     which is mandatory, and the only one that it registers as recommended.
//     Go 1.26 added the other two, SecP256r1MLKEM768 and SecP384r1MLKEM1024.
//   - Go 1.26: "The new crypto/hpke package implements Hybrid Public Key
//     Encryption (HPKE) as specified in RFC 9180, including support for
//     post-quantum hybrid KEMs", on top of crypto/mlkem.
//   - Go 1.27: "The new crypto/mldsa package implements the post-quantum
//     ML-DSA signature scheme specified in FIPS 204", and "crypto/tls now
//     supports ML-DSA signatures in TLS 1.3", which is draft-ietf-tls-mldsa.
//     In crypto/tls, "the MLKEM1024 key exchange is now supported", which is
//     a group of draft-ietf-tls-mlkem. A program has to enable that one, with
//     Config.CurvePreferences.
//
// A binary that makes TLS connections also implements the algorithm under
// each protocol. It need not link crypto/mlkem for that: crypto/tls used an
// internal package before Go 1.26.
//
// Two packages of the standard library make keys of their own, so linking
// one voids the rule for the functions that make a key. The initialization of
// crypto/hpke builds its hybrid KEMs out of those of crypto/mlkem, and
// crypto/x509 makes a crypto/mldsa key of what it finds in a certificate or a
// PKCS #8 file. That misses a binary that links such a package and makes keys
// itself, yet neither generates one nor verifies a signature.
//
// As of Go 1.27 the standard library has no SLH-DSA (FIPS 205), so PQC-SLHDSA
// is never generated.
var goPQCRules = []goPQCRule{
	{uses: goMLKEMFuncs, since: "go1.24", packages: []string{"PQC-MLKEM"}},
	{uses: goMLKEMKeyFuncs, unless: "crypto/hpke", since: "go1.24", packages: []string{"PQC-MLKEM"}},
	{uses: goHPKEMLKEMFuncs, since: "go1.26", packages: []string{"PQC-MLKEM"}},
	{uses: goMLDSAFuncs, since: "go1.27", packages: []string{"PQC-MLDSA"}},
	{uses: goMLDSAKeyFuncs, unless: "crypto/x509", since: "go1.27", packages: []string{"PQC-MLDSA"}},
	{uses: goTLSFuncs, since: "go1.24", packages: []string{"PQC-MLKEM", "PQC-RFC-10024"}},
	{uses: goTLSFuncs, since: "go1.27", packages: []string{"PQC-MLDSA", "PQC-DRAFT-IETF-TLS-MLDSA", "PQC-DRAFT-IETF-TLS-MLKEM"}},
}

// goPQCToolchain returns the Go release that built the binary with the given
// build info, and whether PQC-* dependencies are generated for that binary.
//
// Only a non-FIPS binary from a Chainguard Go toolchain gets any. Those
// toolchains stamp chainguard_go_package, which stands for a repository that
// has the PQC-* packages: anywhere else, the dependency would make the package
// uninstallable. What a FIPS binary may claim depends on its validated
// cryptographic module rather than on the Go release, so those are skipped.
func goPQCToolchain(bi *buildinfo.BuildInfo) (string, bool) {
	var chainguard bool
	for _, setting := range bi.Settings {
		switch setting.Key {
		case "chainguard_go_package":
			chainguard = setting.Value != ""
		case "chainguard_cryptographic_module":
			return "", false
		case "GOFIPS140":
			if setting.Value != "off" {
				return "", false
			}
		case "microsoft_systemcrypto":
			if setting.Value == "1" {
				return "", false
			}
		}
	}
	if !chainguard {
		return "", false
	}

	// GoVersion is "go1.27.1", or "go1.27.1 X:jsonv2" when built with a
	// GOEXPERIMENT. A development toolchain ("devel go1.28-...") is not a
	// release, and gets nothing.
	goVersion, _, _ := strings.Cut(bi.GoVersion, " ")
	if !version.IsValid(goVersion) {
		return "", false
	}
	return goVersion, true
}

// goPQCNames returns the functions and the packages that goPQCRules look for.
func goPQCNames() (funcs, pkgs []string) {
	for _, rule := range goPQCRules {
		for _, name := range rule.uses {
			if !slices.Contains(funcs, name) {
				funcs = append(funcs, name)
			}
		}
		if rule.unless != "" && !slices.Contains(pkgs, rule.unless) {
			pkgs = append(pkgs, rule.unless)
		}
	}
	return funcs, pkgs
}

// goPQCPackages returns the PQC-* packages that a binary depends on, given
// the Go release that built it and which of goPQCNames it links.
func goPQCPackages(goVersion string, linked map[string]bool) []string {
	var pkgs []string
	for _, rule := range goPQCRules {
		if version.Compare(goVersion, rule.since) < 0 || linked[rule.unless] {
			continue
		}
		if !slices.ContainsFunc(rule.uses, func(name string) bool { return linked[name] }) {
			continue
		}
		for _, pkg := range rule.packages {
			if !slices.Contains(pkgs, pkg) {
				pkgs = append(pkgs, pkg)
			}
		}
	}
	slices.Sort(pkgs)
	return pkgs
}

// goLinked reports which of the named functions the Go binary ef links, and
// of which of the named packages it links any function.
//
// The Go linker drops the functions that nothing reaches. The ones it keeps,
// and the ones inlined into them, are named in the pclntab section, which the
// runtime needs and so survives stripping. A binary without that section is
// an error, because what it links is not known.
func goLinked(ef *elf.File, funcs, pkgs []string) (map[string]bool, error) {
	// Since Go 1.26 the section has this name in every build mode, whichever
	// linker links the binary. Before that a position-independent binary
	// kept the table under .data.rel.ro, where the C linker, which links the
	// binaries that have C code, merged it into .data.rel.ro itself.
	sec := ef.Section(".gopclntab")
	if sec == nil {
		sec = ef.Section(".data.rel.ro.gopclntab")
	}
	if sec == nil {
		return nil, errors.New("no pclntab section")
	}

	// The names are NUL-terminated, and the package path of a function ends
	// at the first dot after its last slash.
	names := slices.Concat(funcs, pkgs)
	needles := make([][]byte, 0, len(names))
	for _, name := range funcs {
		needles = append(needles, []byte("\x00"+name+"\x00"))
	}
	for _, name := range pkgs {
		needles = append(needles, []byte("\x00"+name+"."))
	}
	found, err := readerContains(sec.Open(), needles)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", sec.Name, err)
	}

	linked := make(map[string]bool, len(names))
	for i, name := range names {
		if found[i] {
			linked[name] = true
		}
	}
	return linked, nil
}

// readerContains reports, for each needle, whether what r reads contains it.
// It reads in chunks, because the pclntab of a large binary is tens of
// megabytes or more.
func readerContains(r io.Reader, needles [][]byte) ([]bool, error) {
	found := make([]bool, len(needles))
	missing := len(needles)

	// The tail of each chunk is kept, so that a match across two chunks is
	// found. A chunk without what all needles start with has none of them,
	// which saves looking for each one.
	keep := 0
	var prefix []byte
	for i, needle := range needles {
		keep = max(keep, len(needle)-1)
		if i == 0 {
			prefix = needle
		}
		for !bytes.HasPrefix(needle, prefix) {
			prefix = prefix[:len(prefix)-1]
		}
	}
	buf := make([]byte, keep+64<<10)
	n := 0
	for {
		m, err := io.ReadFull(r, buf[n:])
		n += m
		if bytes.Contains(buf[:n], prefix) {
			for i, needle := range needles {
				if !found[i] && bytes.Contains(buf[:n], needle) {
					found[i] = true
					missing--
				}
			}
		}
		if missing == 0 || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return found, nil
		}
		if err != nil {
			return nil, err
		}
		n = copy(buf, buf[n-keep:])
	}
}

// rustPQCRule adds dependencies on PQC-* packages to a Rust binary that links
// code of a crate.
//
// A Rust binary has no table of the functions that it links. What survives
// stripping is where its panics come from: a function that can panic refers
// to a location, which points to the path of its source file, and the linker
// drops the location along with a function that nothing reaches. The path of
// a crate from the registry ends in the crate, its version, and the file:
//
//	/home/build/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/rustls-0.23.49/src/crypto/aws_lc_rs/tls13.rs
//
// So a rule holds for a binary in which something points to a path into the
// directory of a crate where the code is. The path alone is not enough: the
// compiler keeps the paths of a whole compilation unit together, and the
// linker keeps all of them for one that is used.
//
// A rule can miss. Code that cannot panic has no location, a build that
// remaps paths leaves none that say where they are from, and a compiler
// older than Rust 1.89 does not end the paths with the NUL that tells where
// they begin.
type rustPQCRule struct {
	// crate is the crate, as its registry names it.
	crate string
	// dir is the directory of the crate that the code is in, relative to
	// the crate, with a trailing slash.
	dir string
	// since is the first version of the crate that the rule applies to. It
	// is empty for a rule that applies to all of them.
	since string
	// packages are the PQC-* packages of wolfi-dev/os to depend on.
	packages []string
}

// rustPQCRules are for crates written in Rust. A binary whose cryptography is
// a C library gets nothing: OpenSSL as a shared library is its own package,
// and OpenSSL, AWS-LC or BoringSSL linked statically leave no path.
var rustPQCRules = []rustPQCRule{
	// The provider of rustls that uses AWS-LC, which is the default one.
	// The release notes of rustls 0.23.22: "Support for
	// post-quantum-secure key exchange using X25519MLKEM768 when using the
	// aws-lc-rs provider. This is supported by default". That is a group
	// of RFC 10024. The provider that uses ring has no post-quantum
	// cryptography.
	{crate: "rustls", dir: "src/crypto/aws_lc_rs/", since: "0.23.22", packages: []string{"PQC-MLKEM", "PQC-RFC-10024"}},
	// The release notes of rustls 0.23.44: "Support for post-quantum
	// secure ML-DSA certificates is now enabled by default in the
	// aws-lc-rs crypto provider."
	{crate: "rustls", dir: "src/crypto/aws_lc_rs/", since: "0.23.44", packages: []string{"PQC-DRAFT-IETF-TLS-MLDSA", "PQC-MLDSA"}},

	// The implementations of RustCrypto. ml-kem 0.2.0: "Update to FIPS 203
	// final". slh-dsa 0.1.0: "Implement changes from FIP 205 Initial
	// Public Draft -> FIPS 205 Final". ml-dsa began after FIPS 204.
	{crate: "ml-kem", dir: "src/", since: "0.2.0", packages: []string{"PQC-MLKEM"}},
	{crate: "ml-dsa", dir: "src/", packages: []string{"PQC-MLDSA"}},
	{crate: "slh-dsa", dir: "src/", since: "0.1.0", packages: []string{"PQC-SLHDSA"}},
}

// rustPQCNamespaces are the namespaces of the melange builds whose
// repositories have the PQC-* packages: wolfi-dev/os, and what Chainguard
// builds on top of it.
var rustPQCNamespaces = []string{"chainguard", "wolfi"}

// rustCrate is a crate that a Rust binary was built from.
type rustCrate struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Kind is "build" for a crate that only build scripts and procedural
	// macros use, which is not in the binary.
	Kind string `json:"kind"`
}

// rustAuditLimit is the most audit data that rustCrates reads: far more than
// the tens of kilobytes that the largest dependency trees take.
const rustAuditLimit = 8 << 20

// rustCrates returns the crates that the Rust binary ef was built from, or
// none if cargo auditable did not build it. That is the data which cargo
// auditable embeds, and melange's cargo/build pipeline builds with it.
//
// The data is what the package of the binary depends on, with the features
// that its workspace is built with, so it names crates that the binary links
// nothing of: it says which versions to look for, not what is linked.
func rustCrates(ef *elf.File) ([]rustCrate, error) {
	sec := ef.Section(".dep-v0")
	if sec == nil {
		return nil, nil
	}
	crates, err := readRustAudit(sec.Open())
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", sec.Name, err)
	}
	return crates, nil
}

// readRustAudit reads the audit data of cargo auditable, which is
// zlib-compressed JSON.
func readRustAudit(r io.Reader) ([]rustCrate, error) {
	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	data, err := io.ReadAll(io.LimitReader(zr, rustAuditLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > rustAuditLimit {
		return nil, fmt.Errorf("more than %d bytes of audit data", rustAuditLimit)
	}

	var audit struct {
		Packages []rustCrate `json:"packages"`
	}
	if err := json.Unmarshal(data, &audit); err != nil {
		return nil, err
	}
	return audit.Packages, nil
}

// elfPackageMetadataNote is the type of the note that holds the package
// metadata of an ELF file, which its owner "FDO" defines in
// https://systemd.io/ELF_PACKAGE_METADATA/.
const elfPackageMetadataNote = 0xcafe1a7e

// elfPackageOS returns the "os" of the package metadata of ef, or "" if it
// has none. melange has the C linker write that note to what it links, with
// the namespace of the build as "os". The Rust compiler links with the C
// linker, so the note says who built a Rust binary.
func elfPackageOS(ef *elf.File) (string, error) {
	sec := ef.Section(".note.package")
	if sec == nil {
		return "", nil
	}
	// a few hundred bytes of JSON
	if sec.Size > 1<<20 {
		return "", fmt.Errorf("reading %s: %d bytes of notes", sec.Name, sec.Size)
	}
	data, err := sec.Data()
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", sec.Name, err)
	}
	namespace, err := packageMetadataOS(data, ef.ByteOrder)
	if err != nil {
		return "", fmt.Errorf("parsing %s: %w", sec.Name, err)
	}
	return namespace, nil
}

// packageMetadataOS returns the "os" of the package metadata among the ELF
// notes in data, or "" if there is none.
func packageMetadataOS(data []byte, order binary.ByteOrder) (string, error) {
	// Each note is three words, the sizes of its name and its description
	// and its type, then the name and the description, each padded to a
	// word.
	for len(data) >= 12 {
		nameSize := uint64(order.Uint32(data))
		descSize := uint64(order.Uint32(data[4:]))
		noteType := order.Uint32(data[8:])
		data = data[12:]

		descStart := (nameSize + 3) &^ 3
		descEnd := descStart + descSize
		if descEnd > uint64(len(data)) {
			return "", fmt.Errorf("a note of %d bytes in %d", descEnd, len(data))
		}
		if noteType == elfPackageMetadataNote && string(data[:nameSize]) == "FDO\x00" {
			var metadata struct {
				OS string `json:"os"`
			}
			if err := json.Unmarshal(bytes.TrimRight(data[descStart:descEnd], "\x00"), &metadata); err != nil {
				return "", err
			}
			return metadata.OS, nil
		}
		data = data[min((descEnd+3)&^3, uint64(len(data))):]
	}
	return "", nil
}

// rustPQCPaths returns the paths that show the code of rustPQCRules in a
// binary built from crates, and for each path the index of its rule. A binary
// built for FIPS has none.
func rustPQCPaths(crates []rustCrate) (paths []string, rules []int) {
	// AWS-LC is the only FIPS module that the crates of rustPQCRules use
	if slices.ContainsFunc(crates, func(crate rustCrate) bool {
		return crate.Name == "aws-lc-fips-sys" && crate.Kind != "build"
	}) {
		return nil, nil
	}

	for i, rule := range rustPQCRules {
		// whether the binary was built from the crate, and from no
		// version of it that is too old
		built, onlySince := false, true
		for _, crate := range crates {
			if crate.Name != rule.crate || crate.Kind == "build" {
				continue
			}
			if rule.since != "" && semver.Compare("v"+crate.Version, "v"+rule.since) < 0 {
				onlySince = false
				continue
			}
			built = true
			// the registry, and cargo vendor --versioned-dirs
			paths = append(paths, "/"+crate.Name+"-"+crate.Version+"/"+rule.dir)
			rules = append(rules, i)
		}
		// cargo vendor, and a git repository, do not name the version
		if built && onlySince {
			paths = append(paths, "/"+rule.crate+"/"+rule.dir)
			rules = append(rules, i)
		}
	}
	return paths, rules
}

// rustPathMax is the longest path that readerStrings looks back for the
// start of: PATH_MAX.
const rustPathMax = 4096

// readerStrings calls yield for each occurrence of a needle in what r reads,
// with the index of the needle and the offset in r of the NUL-terminated
// string that the occurrence is in. It skips an occurrence that is more than
// rustPathMax into its string.
func readerStrings(r io.Reader, needles [][]byte, yield func(needle int, offset int64)) error {
	longest := 0
	for _, needle := range needles {
		longest = max(longest, len(needle))
	}
	if longest == 0 {
		return nil
	}

	// buf is a window on r that starts at base. An occurrence is reported
	// once all of it is in the window, with rustPathMax before it to find
	// the start of its string in: buf[:searched] is what has been
	// searched for the start of an occurrence.
	keep := rustPathMax + longest - 1
	buf := make([]byte, 0, keep+64<<10)
	var base int64
	searched := 0
	for {
		n, err := io.ReadFull(r, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		eof := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !eof {
			return err
		}

		// an occurrence that starts at or after limit may be cut short
		limit := len(buf)
		if !eof {
			limit = max(len(buf)-longest+1, searched)
		}
		for i, needle := range needles {
			for from := searched; from < limit; {
				at := bytes.Index(buf[from:], needle)
				if at < 0 || from+at >= limit {
					break
				}
				at += from
				from = at + 1
				start := bytes.LastIndexByte(buf[:at], 0) + 1
				if start == 0 && base > 0 || at-start > rustPathMax {
					continue
				}
				yield(i, base+int64(start))
			}
		}
		if eof {
			return nil
		}

		searched = limit
		if drop := len(buf) - keep; drop > 0 {
			copy(buf, buf[drop:])
			buf = buf[:keep]
			base += int64(drop)
			searched -= drop
		}
	}
}

// elfPointers returns those of addrs that something in ef points to: a
// relocation, which is how the pointers of a position-independent binary are
// made, or a word of the data that holds the pointers that need none.
func elfPointers(ef *elf.File, addrs map[uint64]bool) (map[uint64]bool, error) {
	wordSize := 8
	if ef.Class == elf.ELFCLASS32 {
		wordSize = 4
	}
	word := func(b []byte) uint64 {
		if wordSize == 4 {
			return uint64(ef.ByteOrder.Uint32(b))
		}
		return ef.ByteOrder.Uint64(b)
	}

	found := map[uint64]bool{}
	for _, sec := range ef.Sections {
		// each record of sec is size bytes, and may have an address in its
		// last word
		var size int
		switch {
		case sec.Flags&elf.SHF_ALLOC == 0:
			continue
		case sec.Type == elf.SHT_RELA: //nolint:misspell // relocations with addends
			// the offset, the type and symbol, and the addend
			size = 3 * wordSize
		case sec.Name == ".data.rel.ro", sec.Name == ".rodata" && ef.Type == elf.ET_EXEC:
			size = wordSize
		default:
			continue
		}

		r := bufio.NewReaderSize(sec.Open(), 64<<10)
		record := make([]byte, size)
		for {
			if _, err := io.ReadFull(r, record); err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					break
				}
				return nil, fmt.Errorf("reading %s: %w", sec.Name, err)
			}
			if addr := word(record[size-wordSize:]); addrs[addr] {
				found[addr] = true
			}
		}
	}
	return found, nil
}

// rustPathLimit is the most paths of the crates of rustPQCRules that rustPQC
// looks for a pointer to. A crate has one for each of its source files.
const rustPathLimit = 4096

// rustPQC returns the PQC-* packages for the post-quantum cryptography that
// the Rust binary ef links, sorted. It returns none for a binary that is not
// one of Rust, that cargo auditable did not build, that melange did not build
// for one of rustPQCNamespaces, or that is built for FIPS.
func rustPQC(ef *elf.File) ([]string, error) {
	if ef.Section(".dep-v0") == nil {
		return nil, nil
	}
	namespace, err := elfPackageOS(ef)
	if err != nil || !slices.Contains(rustPQCNamespaces, namespace) {
		return nil, err
	}
	crates, err := rustCrates(ef)
	if err != nil {
		return nil, err
	}
	paths, rules := rustPQCPaths(crates)
	if len(paths) == 0 {
		return nil, nil
	}
	// the strings of a Rust binary
	sec := ef.Section(".rodata")
	if sec == nil {
		return nil, errors.New("no .rodata section")
	}
	needles := make([][]byte, 0, len(paths))
	for _, path := range paths {
		needles = append(needles, []byte(path))
	}

	// the addresses of the paths, and the rules that each is for
	addrs := map[uint64]bool{}
	addrRules := map[uint64][]int{}
	if err := readerStrings(sec.Open(), needles, func(needle int, offset int64) {
		addr := sec.Addr + uint64(offset)
		if len(addrs) < rustPathLimit || addrs[addr] {
			addrs[addr] = true
			addrRules[addr] = append(addrRules[addr], rules[needle])
		}
	}); err != nil {
		return nil, fmt.Errorf("reading %s: %w", sec.Name, err)
	}
	if len(addrs) == 0 {
		return nil, nil
	}
	live, err := elfPointers(ef, addrs)
	if err != nil {
		return nil, err
	}

	var pkgs []string
	for addr := range live {
		for _, rule := range addrRules[addr] {
			for _, pkg := range rustPQCRules[rule].packages {
				if !slices.Contains(pkgs, pkg) {
					pkgs = append(pkgs, pkg)
				}
			}
		}
	}
	slices.Sort(pkgs)
	return pkgs, nil
}

// TODO(xnox): Note remove this feature flag, once successful
// note this can generate depends on pc: files that do not exist in
// wolfi, however package install tests will catch that in presubmit
var generateRuntimePkgConfigDeps = true

// generatePkgConfigDeps generates a list of provided pkg-config package names and versions,
// as well as dependency relationships.
func generatePkgConfigDeps(ctx context.Context, hdl SCAHandle, generated *config.Dependencies, extraLibDirs []string) error {
	log := clog.FromContext(ctx)
	log.Infof("scanning for pkg-config data...")

	fsys, err := hdl.Filesystem()
	if err != nil {
		return err
	}

	if err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if !strings.HasSuffix(path, ".pc") {
			return nil
		}

		fi, err := d.Info()
		if err != nil {
			return err
		}

		mode := fi.Mode()

		// Sigh.  ncurses uses symlinks to alias .pc files to other .pc files.
		// Skip the symlinks for now.
		if mode.Type()&fs.ModeSymlink == fs.ModeSymlink {
			return nil
		}

		// TODO(kaniini): Sigh.  apkofs should have ReadFile by default.
		dataFile, err := fsys.Open(path)
		if err != nil {
			return nil
		}
		defer dataFile.Close()

		data, err := io.ReadAll(dataFile)
		if err != nil {
			return nil
		}

		// TODO(kaniini): Sigh.  go-pkgconfig should support reading from any io.Reader.
		pkg, err := pkgconfig.Parse(string(data))
		if err != nil {
			log.Warnf("Unable to load .pc file (%s) using pkgconfig: %v", path, err)
			return nil
		}

		pcName := filepath.Base(path)
		pcName, _ = strings.CutSuffix(pcName, ".pc")

		if isInDir(path, []string{"usr/local/lib/pkgconfig/", "usr/local/share/pkgconfig/", "usr/lib/pkgconfig/", "usr/lib64/pkgconfig/", "usr/share/pkgconfig/"}) {
			log.Infof("  found pkg-config %s for %s", pcName, path)
			generated.Provides = append(generated.Provides, fmt.Sprintf("pc:%s=%s", pcName, hdl.Version()))

			if generateRuntimePkgConfigDeps {
				// TODO(kaniini): Capture version relationships here too.  In practice, this does not matter
				// so much though for us.
				for _, dep := range pkg.Requires {
					log.Infof("  found pkg-config dependency (requires) %s for %s", dep.Identifier, path)
					generated.Runtime = append(generated.Runtime, fmt.Sprintf("pc:%s", dep.Identifier))
				}

				for _, dep := range pkg.RequiresPrivate {
					log.Infof("  found pkg-config dependency (requires private) %s for %s", dep.Identifier, path)
					generated.Runtime = append(generated.Runtime, fmt.Sprintf("pc:%s", dep.Identifier))
				}

				for _, dep := range pkg.RequiresInternal {
					log.Infof("  found pkg-config dependency (requires internal) %s for %s", dep.Identifier, path)
					generated.Runtime = append(generated.Runtime, fmt.Sprintf("pc:%s", dep.Identifier))
				}
			}
		} else {
			log.Infof("  found vendored pkg-config %s for %s", pcName, path)
			generated.Vendored = append(generated.Vendored, fmt.Sprintf("pc:%s=%s", pcName, hdl.Version()))
		}

		return nil
	}); err != nil {
		return err
	}

	return nil
}

// generatePerlDeps generates a perl dependency for packages which ship
// Perl modules.
func generatePerlDeps(ctx context.Context, hdl SCAHandle, generated *config.Dependencies, extraLibDirs []string) error {
	log := clog.FromContext(ctx)
	log.Infof("scanning for perl modules...")

	fsys, err := hdl.Filesystem()
	if err != nil {
		return err
	}

	perlModuleMatchUsrLib, err := fs.Glob(fsys, "usr/lib/perl[0-9]*/*_perl")
	if err != nil {
		return err
	}
	perlModuleMatchLib, err := fs.Glob(fsys, "lib/perl[0-9]*/*_perl")
	if err != nil {
		return err
	}

	perlModuleMatch := slices.Clone(perlModuleMatchUsrLib)
	perlModuleMatch = append(perlModuleMatch, perlModuleMatchLib...)
	if len(perlModuleMatch) == 0 {
		return nil
	}

	// Get the 'perlN' component of the path
	perlVersion := strings.Split(perlModuleMatch[0], "/")[2]
	// Remove the 'perl' prefix
	perlVersion, _ = strings.CutPrefix(perlVersion, "perl")
	log.Debugf("  perl module depends on Perl version %s", perlVersion)

	// Do not add a Perl dependency if one already exists.
	if slices.Contains(hdl.BaseDependencies().Runtime, "perl") {
		log.Warnf("%s: Perl dependency 'perl' already specified, consider removing it in favor of SCA-generated dependency", hdl.PackageName())
		return nil
	}

	log.Infof("  found perl module, generating perl~%s dependency", perlVersion)
	generated.Runtime = append(generated.Runtime, fmt.Sprintf("perl~%s", perlVersion))

	return nil
}

// generatePythonDeps generates a python-3.X-base dependency for packages which ship
// Python modules.
func generatePythonDeps(ctx context.Context, hdl SCAHandle, generated *config.Dependencies, extraLibDirs []string) error {
	log := clog.FromContext(ctx)
	log.Infof("scanning for python modules...")

	fsys, err := hdl.Filesystem()
	if err != nil {
		return err
	}

	var pythonModuleVer string
	if err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Python modules are installed in paths such as /usr/lib/pythonX.Y/site-packages/...,
		// so if we find a directory named site-packages, and its parent is a pythonX.Y directory,
		// then we have a Python module directory.
		basename := filepath.Base(path)
		if basename != "site-packages" {
			return nil
		}

		parent := filepath.Dir(path)
		basename = filepath.Base(parent)
		if !strings.HasPrefix(basename, "python") {
			return nil
		}

		// This probably shouldn't ever happen, but lets check to make sure.
		if !d.IsDir() {
			return nil
		}

		// This takes the X.Y part of the pythonX.Y directory name as the version to pin against.
		// If the X.Y part is not present, then pythonModuleVer will remain an empty string and
		// no dependency will be generated.
		pythonModuleVer = basename[6:]
		return nil
	}); err != nil {
		return err
	}

	// Nothing to do...
	if pythonModuleVer == "" {
		return nil
	}

	// Do not add a Python dependency if one already exists.
	for _, dep := range hdl.BaseDependencies().Runtime {
		if strings.HasPrefix(dep, "python") {
			log.Warnf("%s: Python dependency %q already specified, consider removing it in favor of SCA-generated dependency", hdl.PackageName(), dep)
			return nil
		}
	}

	log.Infof("  found python module, generating python-%s-base dependency", pythonModuleVer)
	generated.Runtime = append(generated.Runtime, fmt.Sprintf("python-%s-base", pythonModuleVer))

	return nil
}

// generateRubyDeps generates a ruby-X.Y dependency for packages which ship
// Ruby gems.
func generateRubyDeps(ctx context.Context, hdl SCAHandle, generated *config.Dependencies, extraLibDirs []string) error {
	log := clog.FromContext(ctx)
	log.Infof("scanning for ruby gems...")

	fsys, err := hdl.Filesystem()
	if err != nil {
		return err
	}

	rubyGemMatchesUsrLib, err := fs.Glob(fsys, "usr/lib/ruby/gems/[0-9]*.[0-9]*.[0.9]*/gems")
	if err != nil {
		return err
	}
	rubyGemMatchesLib, err := fs.Glob(fsys, "lib/ruby/gems/[0-9]*.[0-9]*.[0.9]*/gems")
	if err != nil {
		return err
	}

	rubyGemMatches := slices.Clone(rubyGemMatchesUsrLib)
	rubyGemMatches = append(rubyGemMatches, rubyGemMatchesLib...)
	if len(rubyGemMatches) == 0 {
		return nil
	}

	// This takes the first X.Y part of the usr/lib/ruby/gems/X.Y.Z directory name
	// as the version to pin against.
	majorMinorMicro := filepath.Base(filepath.Dir(rubyGemMatches[0]))
	rubyGemVer := strings.TrimSuffix(majorMinorMicro, filepath.Ext(majorMinorMicro))

	// Nothing to do...
	if rubyGemVer == "" {
		return nil
	}

	// Do not add a Ruby dependency if one already exists.
	for _, dep := range hdl.BaseDependencies().Runtime {
		if strings.HasPrefix(dep, "ruby-") {
			log.Warnf("%s: Ruby dependency %q already specified, consider removing it in favor of SCA-generated dependency", hdl.PackageName(), dep)
			return nil
		}

		if dep == "ruby" {
			log.Warnf("%s: Ruby dependency already specified", hdl.PackageName())
			return nil
		}
	}

	log.Infof("  found ruby gem, generating ruby-%s dependency", rubyGemVer)
	generated.Runtime = append(generated.Runtime, fmt.Sprintf("ruby-%s", rubyGemVer))

	return nil
}

// For a documentation package add a dependency on man-db and / or texinfo as appropriate
func generateDocDeps(ctx context.Context, hdl SCAHandle, generated *config.Dependencies, extraLibDirs []string) error {
	log := clog.FromContext(ctx)
	log.Infof("scanning for -doc package...")
	if !strings.HasSuffix(hdl.PackageName(), "-doc") {
		return nil
	}

	fsys, err := hdl.Filesystem()
	if err != nil {
		return err
	}

	if err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if isInDir(path, []string{"usr/share/man"}) {
			// Do not add a man-db dependency if one already exists.
			for _, dep := range hdl.BaseDependencies().Runtime {
				if dep == "man-db" {
					log.Warnf("%s: man-db dependency already specified, consider removing it in favor of SCA-generated dependency", hdl.PackageName())
				}
			}

			log.Infof("  found files in /usr/share/man/ in package, generating man-db dependency")
			generated.Runtime = append(generated.Runtime, "man-db")
		}

		if isInDir(path, []string{"usr/share/info"}) {
			// Do not add a texinfo dependency if one already exists.
			for _, dep := range hdl.BaseDependencies().Runtime {
				if dep == "texinfo" {
					log.Warnf("%s: texinfo dependency already specified, consider removing it in favor of SCA-generated dependency", hdl.PackageName())
				}
			}

			log.Infof("  found files in /usr/share/info/ in package, generating texinfo dependency")
			generated.Runtime = append(generated.Runtime, "texinfo")
		}
		return nil
	}); err != nil {
		return err
	}

	return nil
}

func sonameLibver(soname string) string {
	parts := strings.Split(soname, ".so.")
	if len(parts) < 2 {
		return "0"
	}

	libver := parts[1]
	for _, r := range libver {
		if r != '.' && !unicode.IsDigit(r) {
			// Not a number, 0 should be fine?
			// TODO: Consider looking at filename?
			return "0"
		}
	}

	return libver
}

func getShbang(fp io.Reader) (string, error) {
	// python3 and sh are symlinks and generateCmdProviders currently only considers
	// regular files. Since nothing will fulfill such a depend, do not generate one.
	//
	// There are multiple variants of luajit; one maintained by OpenResty, and several
	// per each fluent-bit stream. We don't want to pull in the incorrect variant so do
	// not generate a dependency on cmd:luajit when found in a shebang.
	ignores := map[string]bool{"python3": true, "python": true, "sh": true, "awk": true, "luajit": true}

	buf := make([]byte, 80)
	blen, err := io.ReadFull(fp, buf)
	switch {
	case errors.Is(err, io.EOF):
		return "", nil
	case errors.Is(err, io.ErrUnexpectedEOF):
		if blen < 2 {
			return "", nil
		}
	case err != nil:
		return "", err
	}

	if !bytes.HasPrefix(buf, []byte("#!")) {
		return "", nil
	}

	line1 := string(buf[2:blen])
	endl := strings.Index(line1, "\n")
	if endl >= 0 {
		line1 = line1[:endl]
	}
	toks := strings.Fields(line1)
	if len(toks) == 0 {
		// Empty shebang line (just "#!" with whitespace)
		return "", nil
	}
	bin := toks[0]

	// if #! is '/usr/bin/env foo', then use next arg as the dep
	if bin == "/usr/bin/env" {
		switch {
		case len(toks) == 1:
			return "", fmt.Errorf("a shbang of only '/usr/bin/env'")
		case len(toks) == 2:
			bin = toks[1]
		case len(toks) >= 3 && toks[1] == "-S" && !strings.HasPrefix(toks[2], "-"):
			bin = toks[2]
		default:
			return "", fmt.Errorf("a shbang of only '/usr/bin/env' with multiple arguments (%d %s)", len(toks), strings.Join(toks, " "))
		}
	}

	if isIgnored := ignores[filepath.Base(bin)]; isIgnored {
		return "", nil
	}

	return bin, nil
}

func generateShbangDeps(ctx context.Context, hdl SCAHandle, generated *config.Dependencies, extraLibDirs []string) error {
	log := clog.FromContext(ctx)
	log.Infof("scanning for shbang deps...")

	fsys, err := hdl.Filesystem()
	if err != nil {
		return err
	}

	cmds := map[string]string{}
	if err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.Type()&fs.ModeSymlink == fs.ModeSymlink {
			return nil
		}

		if !strings.HasPrefix(path, "usr/bin/") &&
			!strings.HasPrefix(path, "usr/local/bin/") &&
			!strings.HasPrefix(path, "usr/local/sbin/") {
			return nil
		}

		if d.Type().IsDir() {
			return nil
		}

		if fp, err := fsys.Open(path); err == nil {
			shbang, err := getShbang(fp)
			if err != nil {
				log.Warnf("Error reading shbang from %s: %v", path, err)
			} else if shbang != "" {
				cmds[filepath.Base(shbang)] = path
			}
			if err := fp.Close(); err != nil {
				log.Warnf("Error closing %s: %v", path, err)
			}
		} else {
			log.Infof("Failed to open %s: %v", path, err)
		}
		return nil
	}); err != nil {
		return err
	}

	for base, path := range cmds {
		log.Infof("Added shbang dep cmd:%s for %s", base, path)
		generated.Runtime = append(generated.Runtime, "cmd:"+base)
	}

	return nil
}

// Analyze runs the SCA analyzers on a given SCA handle, modifying the generated dependencies
// set as needed.
func Analyze(ctx context.Context, hdl SCAHandle, generated *config.Dependencies) error {
	extraLibDirs, err := getLdSoConfDLibPaths(ctx, hdl)
	if err != nil {
		return err
	}

	generators := []DependencyGenerator{
		generateSharedObjectNameDeps,
		generateCmdProviders,
		generateDocDeps,
		generatePkgConfigDeps,
		generatePerlDeps,
		generatePythonDeps,
		generateRubyDeps,
		generateShbangDeps,
		generateKernelDeps,
	}

	for _, gen := range generators {
		if err := gen(ctx, hdl, generated, extraLibDirs); err != nil {
			return err
		}
	}

	generated.Runtime = slices.Compact(slices.Sorted(slices.Values(generated.Runtime)))
	generated.Provides = slices.Compact(slices.Sorted(slices.Values(generated.Provides)))
	generated.Vendored = slices.Compact(slices.Sorted(slices.Values(generated.Vendored)))

	if hdl.Options().NoCommands {
		generated.Provides = slices.DeleteFunc(generated.Provides, func(s string) bool {
			return strings.HasPrefix(s, "cmd:")
		})

		generated.Runtime = slices.DeleteFunc(generated.Runtime, func(s string) bool {
			return strings.HasPrefix(s, "cmd:")
		})
	}

	if hdl.Options().NoDepends {
		generated.Runtime = nil
	}

	if hdl.Options().NoProvides {
		generated.Provides = nil
	}

	return nil
}
