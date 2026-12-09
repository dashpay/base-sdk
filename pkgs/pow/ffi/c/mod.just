# Recipes for the dash-pow C bindings, run as `just pow::ffi::c::<recipe>`

import '../../../../bazel/mod.just'

# Build static and shared libraries with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/pow/ffi/...

# Install the libraries and headers in `prefix`, with the pkg-config definition on Unix
install prefix *args:
    bazel run -c opt {{ args }} //pkgs/pow/ffi/c:install -- --destdir={{ quote(join(invocation_directory(), prefix)) }}
