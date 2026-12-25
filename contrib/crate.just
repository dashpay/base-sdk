# Recipes every crate module shares, from the `crate`, `crates` and `feat_*`
# lists it sets

import 'cargo.just'

hidden := if feat_hidden == "" { "" } else { "--exclude-features " + quote(feat_hidden) }
disjoint := if feat_disjoint == "" { "" } else { "--mutually-exclusive-features " + quote(feat_disjoint) }

# Build crate with cargo
[positional-arguments]
build *args='--features=full':
    cargo build -p {{ crate }} "$@"

# Build crate with Bazel
[positional-arguments]
zbuild *args:
    bazel build "$@" //pkgs/{{ file_name(module_directory()) }}/...

# Test crate once per feature, with clippy over feature powerset
test:
    cargo hack {{ crates }} {{ hidden }} {{ powerset }} --exclude-features {{ quote(feat_skip) }} {{ disjoint }} clippy --all-targets -- -D warnings
    cargo hack {{ crates }} {{ hidden }} {{ each }} nextest run --config-file {{ quote(justfile_directory() / ".cargo/nextest.toml") }} --no-tests=warn
    cargo hack {{ crates }} {{ hidden }} {{ each }} test --doc
    cargo hack {{ crates }} {{ hidden }} {{ each }} test --benches
