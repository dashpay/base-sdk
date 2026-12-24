# Recipes for dash-pkc, run as `just pkc::<recipe>`

import '../../contrib/cargo.just'

crates := "-p dash-pkc -p dash-pkc-ffi"

feat_skip := "full portable"
feat_disjoint := "eddsa mldsa mlkem slhdsa"

mod ffi 'ffi/mod.just'

# Build crate with cargo
[positional-arguments]
build *args='--features=full':
    cargo build -p dash-pkc "$@"

# Build crate with Bazel
[positional-arguments]
zbuild *args:
    bazel build "$@" //pkgs/pkc/...

# Test crate once per feature, with clippy over feature powerset, then its bindings
test:
    cargo hack {{ crates }} {{ powerset }} --exclude-features {{ quote(feat_skip) }} --mutually-exclusive-features {{ quote(feat_disjoint) }} clippy --all-targets -- -D warnings
    cargo hack {{ crates }} {{ each }} nextest run --config-file {{ quote(justfile_directory() / ".cargo/nextest.toml") }} --no-tests=warn
    cargo hack {{ crates }} {{ each }} test --doc
    cargo hack {{ crates }} {{ each }} test --benches
    {{ just_executable() }} --justfile {{ justfile() }} pkc::ffi::go::test
