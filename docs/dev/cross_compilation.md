# Cross Compilation

Cross-compilation builds artifacts for a `target` triple that differs from the `host`. `rustc` is a native
cross-compiler once the target standard library is installed through `rustup`, while C/C++ linkers and sysroots come
from host cross-compiler packages (or Bazel for C FFI artifacts).

## Supported targets

| Target | Object Format | Host toolchain |
| --- | --- | --- |
| `aarch64-apple-darwin` | Mach-O | Xcode SDK on macOS |
| `x86_64-apple-darwin` | Mach-O | Xcode SDK on macOS |
| `aarch64-unknown-linux-gnu` | ELF | `gcc-aarch64-linux-gnu` |
| `x86_64-unknown-linux-gnu` | ELF | `gcc-x86-64-linux-gnu` |
| `x86_64-pc-windows-gnu` | PE32+ | `gcc-mingw-w64-x86-64` |
| `wasm32-unknown-unknown` | Wasm | `clang`, `llvm-ar` (for C deps) and `rust-lld` |

> [!NOTE]
> `<target>` spells the triple with underscores, as `cc-rs` reads it (e.g. `CC_aarch64_unknown_linux_gnu`), while
> `<TARGET>` spells the triple in upper case, as `cargo` reads it
> (e.g. `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER`).

For each cross target that needs a C toolchain, set the standard environment variables:

<!-- pyml disable-num-lines 6 table-column-style -->
| Environment Variable | Description |
| --- | --- |
| `CC_<target>` | The C compiler for `target` |
| `CXX_<target>` | The C++ compiler for `target` |
| `AR_<target>` | The archiver for `target` |
| `CARGO_TARGET_<TARGET>_LINKER` | The linker for `target` used by `cargo` |

## Building (Rust)

> [!TIP]
> `--all-targets` is recommended when performing smoke tests to ensure the linker behaves as expected, since it
> brings test binaries into scope. `base-sdk` is primarily a collection of library crates, so without binaries to
> link, configuration failures may not surface.

```bash
rustup target add aarch64-unknown-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
  cargo build --workspace --all-targets --features full --target aarch64-unknown-linux-gnu
```

## Building C FFI targets (Bazel)

Bazel fetches pinned LLVM toolchains and sysroots automatically for cross-compiling C bindings:

```bash
bazel build -c opt --platforms=//bazel:windows_x86_64 //pkgs/pow/ffi/...
```
