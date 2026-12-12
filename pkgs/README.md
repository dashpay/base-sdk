Common build, test, lint and FFI commands are listed below. Run them from the repository root.

## General

| Command | Purpose |
| --- | --- |
| `cargo build --workspace --features full` | Build the workspace with all standard features |
| `cargo hack --workspace --exclude-features default --each-feature build` | Build the workspace once per feature |
| `cargo test --workspace --features full` | Fast test loop during development |
| `cargo bench --workspace --features full` | Run every benchmark in the workspace |
| `cargo mutants` | Run mutation testing over the workspace |
| `python3 contrib/check.py` | Run workspace clippy, tests, doctests, rustdoc and bench checks across feature matrices |
| `python3 contrib/check.py test -p <pkg>` | Run powerset clippy and each-feature tests for a crate |
| `python3 contrib/check.py fuzz` | Replay `dash-pow` fuzz corpora against `sphlib` |
| `python3 contrib/check.py comb` | Verify every commit since `develop`, then run full linters on `HEAD` |
| `python3 maint/lint_all.py` | Run fast linters concurrently |
| `python3 maint/lint_all.py --full` | Run all linters, the Bazel crate-graph check and CodeQL security suites |
| `python3 docs/build_docs.py preview` | Render the documentation site and serve it over localhost |
| `gh actions-lock --no-narrow --no-interactive` | Regenerate `.github/workflows/actions.lock` after workflow edits |
| `gh actions-lock --verify` | Check that `.github/workflows/actions.lock` covers every action and each pin resolves |

## Updating lockfiles

```sh
cargo update --workspace
cargo update --workspace --manifest-path docs/samples/Cargo.toml
cargo update --workspace --manifest-path fuzz/Cargo.toml
bazel mod deps --lockfile_mode=update
```

## AFL++ fuzzing (`dash-pow`)

```sh
git submodule update --init third_party/sphlib
cargo install --locked cargo-afl@0.18.2
cargo afl config --build
sudo python3 contrib/manage_ramdisk.py create --label fuzz --size 8G --exist-ok
RAMDISK=/mnt/mrd-fuzz  # /Volumes/mrd-fuzz on macOS
mkdir -p "$RAMDISK/out"
CARGO_TARGET_DIR="$RAMDISK/target" cargo afl build --release --manifest-path fuzz/Cargo.toml -p dash-pow-fuzz --bin <target>
AFL_AUTORESUME=1 cargo afl fuzz -i fuzz/pow/corpora/<target> -o "$RAMDISK/out/<target>" -x fuzz/dicts/byte_patterns.dict -- "$RAMDISK/target/release/<target>"
python3 contrib/reduce_corpora.py --corpus fuzz/pow/corpora/<target> --output "$RAMDISK/out/<target>" --binary "$RAMDISK/target/release/<target>"
```

For portable baseline fuzzing, build in a separate target dir with `--features dash-pow/portable` and baseline
`RUSTFLAGS` (`-C target-cpu=x86-64` on x86_64, `-C target-cpu=generic` on aarch64).

## Bazel and C FFI

Bazel is used for reproducible C FFI builds and cross-compiled library artifacts.

| Command | Purpose |
| --- | --- |
| `bazel build //...` | Build every Bazel target |
| `bazel build //pkgs/pow/ffi/...` | Build `dash-pow` static and shared C libraries |
| `bazel test //pkgs/pow/ffi/c/...` | Run the C and C++ tests of the `dash-pow` bindings |
| `bazel run -c opt //pkgs/pow/ffi/c:install -- --destdir=<prefix>` | Install headers, libraries and pkg-config files into `<prefix>` |
