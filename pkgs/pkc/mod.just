# Recipes for dash-pkc, run as `just pkc::<recipe>`

import '../../bazel/mod.just'
import '../cargo.just'

crates := "-p dash-pkc"

# Build crate with cargo
build *args='--features full':
    cargo build -p dash-pkc {{ args }}

# Build crate with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/pkc/...

# Test crate once per feature, with clippy over feature powerset
test:
    cargo hack {{ crates }} {{ powerset }} clippy --all-targets -- -D warnings
    cargo hack {{ crates }} {{ each }} nextest run --config-file {{ quote(justfile_directory() / ".cargo/nextest.toml") }} --no-tests=warn
    cargo hack {{ crates }} {{ each }} test --doc
    cargo hack {{ crates }} {{ each }} test --benches
