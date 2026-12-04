---
title: "melange build"
slug: melange_build
url: /docs/md/melange_build.md
draft: false
images: []
type: "article"
toc: true
---
## melange build

Build a package from a YAML configuration file

### Synopsis

Build a package from a YAML configuration file.

```
melange build [flags]
```

### Examples

```
  melange build [config.yaml]
```

### Options

```
      --apk-cache-dir string                                    directory used for cached apk packages (default is system-defined cache directory)
      --arch strings                                            architectures to build for (e.g., x86_64,ppc64le,arm64) -- default is all, unless specified in config
      --build-date string                                       date used for the timestamps of the files inside the image
      --build-option strings                                    build options to enable
      --ca-certificate-append strings                           path to a PEM file of extra CA certificates for the guest to trust (overrides $MELANGE_EXTRA_CA_CERTS)
      --cache-dir string                                        directory used for cached inputs (default "./melange-cache/")
      --cache-source string                                     directory or bucket used for preloading the cache
      --cleanup[=true|false]                                    when enabled, the temp dir used for the guest will be cleaned up after completion (default true)
      --cpu string                                              default CPU resources to use for builds
      --cpumodel string                                         default memory resources to use for builds
      --create-build-log[=true|false]                           creates a package.log file containing a list of packages that were built by the command
      --debug[=true|false]                                      enables debug logging of build pipelines
      --debug-runner[=true|false]                               when enabled, the builder pod will persist after the build succeeds or fails
      --dependency-log string                                   log dependencies to a specified file
      --disk string                                             disk size to use for builds
      --empty-workspace[=true|false]                            whether the build workspace should be empty
      --env-file strings                                        files to use for preloaded environment variables
      --exclude-env-from-recorded-config strings                environment variable keys to omit from the build configuration recorded in built packages (the variables are still set in the build environment)
      --generate-index[=true|false]                             whether to generate APKINDEX.tar.gz (default true)
      --generate-provenance[=true|false]                        generate SLSA provenance for builds (included in a separate .attest.tar.gz file next to the APK)
      --git-commit string                                       commit hash of the git repository containing the build config file (defaults to detecting HEAD)
      --git-repo-url string                                     URL of the git repository containing the build config file (defaults to detecting from configured git remotes)
  -h, --help[=true|false]                                       help for build
      --ignore-signatures[=true|false]                          ignore repository signature verification
  -i, --interactive[=true|false]                                when enabled, attaches stdin with a tty to the pod on failure
  -k, --keyring-append strings                                  path to extra keys to include in the build environment keyring
      --license string                                          license to use for the build config file itself (default "NOASSERTION")
      --lint-require strings                                    linters that must pass (default [dev,infodir,libtool/la-files,setuidgid,tempdir,usrmerge,varempty,worldwrite])
      --lint-warn strings                                       linters that will generate warnings (default [binaryarch,cudaruntimelib,dll,duplicate,dylib,lddcheck,maninfo,nonlinux,object,opt,pkgconf,python/docs,python/multiple,python/test,sbom,srv,staticarchive,strip,unsupportedarch,usrlocal])
      --memory string                                           default memory resources to use for builds
      --namespace string                                        namespace to use in package URLs in SBOM (eg wolfi, alpine) (default "unknown")
      --out-dir string                                          directory where packages will be output (default "./packages/")
      --override-host-triplet-libc-substitution-flavor string   override the flavor of libc for ${{host.triplet.*}} substitutions (e.g. gnu,musl) -- default is gnu (default "gnu")
      --package-append strings                                  extra packages to install for each of the build environments
      --persist-lint-results[=true|false]                       persist lint results to JSON files in packages/{arch}/ directory
      --pipeline-dir string                                     directory used to extend defined built-in pipelines
      --pipeline-dirs strings                                   directories used to extend defined built-in pipelines
  -r, --repository-append strings                               path to extra repositories to include in the build environment
      --rm[=true|false]                                         clean up intermediate artifacts (e.g. container images, temp dirs) (default true)
      --runner string                                           which runner to use to enable running commands, default is based on your platform. Options are ["bubblewrap" "docker" "qemu"]
      --signing-key string                                      key to use for signing
      --source-credential-exempt-host strings                   hosts whose Authorization, sent by a git checkout, the -source package does not record as credentials (hosts the caller supplies a credential for itself, such as a mirror of public upstreams); exact match
      --source-dir string                                       directory used for included sources
      --source-out-dir string                                   directory where -source companions will be output (default: --out-dir)
      --source-package[=true|false]                             also emit a <package>-source companion carrying the resolved configuration, the source directory and every upstream artifact the build fetched (the source-package annotation overrides this per package)
      --strict-sources-from-cache strings                       step kinds (git-checkout) whose steps take their sources only from --cache-dir; the build fails instead of fetching them (runs: steps and language package managers are not restricted; see docs/BUILD-CACHE.md)
      --strip-origin-name[=true|false]                          whether origin names should be stripped (for bootstrap)
      --timeout duration                                        default timeout for builds
      --trace string                                            where to write trace output
      --trace-pipeline-steps[=true|false]                       add a pipelineStep span for each pipeline step that runs, with the step's uses and a SHA-256 hash of its compiled configuration; the hash compares equal only for the same recipe and melange version. Spans are recorded only in the --trace output of melange build or by a tracer provider the calling program installs; melange test has no --trace flag, so there this flag alone writes no trace output
      --vars-file string                                        file to use for preloaded build configuration variables
      --workspace-dir string                                    directory used for the workspace at /home/build
```

### Options inherited from parent commands

```
      --log-level string   log level (e.g. debug, info, warn, error) (default "INFO")
```

### SEE ALSO

* [melange](/docs/md/melange.md)	 - 

