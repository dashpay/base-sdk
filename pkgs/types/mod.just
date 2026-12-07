# Recipes for dash-types and its marker macro, run as `just types::<recipe>`

import '../../bazel/mod.just'

# Build dash-types with cargo
build *args='--features full':
    cargo build -p dash-types {{ args }}

# Build dash-types with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/types/...
