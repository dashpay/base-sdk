# Recipes for dash-script, run as `just script::<recipe>`

import '../../bazel/mod.just'

# Build dash-script with cargo
build *args='--features full':
    cargo build -p dash-script {{ args }}

# Build dash-script with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/script/...
