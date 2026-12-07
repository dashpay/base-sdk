# Recipes for dash-p2p-core, run as `just p2p_core::<recipe>`

import '../../bazel/mod.just'

# Build dash-p2p-core with cargo
build *args='--features full':
    cargo build -p dash-p2p-core {{ args }}

# Build dash-p2p-core with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/p2p_core/...
