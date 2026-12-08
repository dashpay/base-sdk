# Recipes for dash-num, run as `just num::<recipe>`

import '../../bazel/mod.just'

# Build dash-num with cargo
build *args='--features full':
    cargo build -p dash-num {{ args }}

# Build dash-num with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/num/...
