# Recipes for dash-primitives, run as `just primitives::<recipe>`

import '../../bazel/mod.just'

# Build dash-primitives with cargo
build *args='--features full':
    cargo build -p dash-primitives {{ args }}

# Build dash-primitives with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/primitives/...
