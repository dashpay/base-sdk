# Recipes for dash-pow, run as `just pow::<recipe>`

import '../../bazel/mod.just'

mod fuzz '../../fuzz/pow/mod.just'

# Build dash-pow with cargo
build *args='--features full':
    cargo build -p dash-pow {{ args }}

# Build dash-pow with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/pow/...
