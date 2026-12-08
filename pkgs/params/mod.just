# Recipes for dash-params, run as `just params::<recipe>`

import '../../bazel/mod.just'

# Build dash-params with cargo
build *args='--features full':
    cargo build -p dash-params {{ args }}

# Build dash-params with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/params/...
