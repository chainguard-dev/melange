# e2e-tests
.yaml files in this directory will be built by melange via
the 'run-tests' script.

Melange options are based on yaml file name.

 * `*-build.yaml`: run 'melange build'
 * `*-test.yaml`: run 'melange test'
 * `*-build-test`: run 'melange build && melange test'
 * `*-nopkg-test.yaml`: run 'melange test' with an explicit published package
   name and use `--test-package-append` to install `busybox` and `python-3`.
   These fixtures exercise the append flag without pinning to the placeholder
   versions in their manifests.

CI discovers these files automatically and runs each one in its own job, so
they must not depend on artifacts produced by any of the others. To run a
subset locally:

    make test-e2e-pipelines E2E_TESTS="greeter-build-test.yaml"
