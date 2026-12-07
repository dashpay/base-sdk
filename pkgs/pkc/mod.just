# Recipes for dash-pkc, run as `just pkc::<recipe>`

import '../../bazel/mod.just'

# Build dash-pkc with cargo
build *args='--features full':
    cargo build -p dash-pkc {{ args }}

# Build dash-pkc with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/pkc/...
