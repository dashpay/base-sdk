# Fuzzing recipes for bells, run as `just bells::fuzz::<recipe>`

import '../../contrib/afl.just'

# AFL++ needs `cargo afl system-config` again after every reboot.
# Install cargo-afl and build AFL++
setup: setup_afl

# Replay the corpora natively and as a baseline `portable` build
test:
    cargo test --locked -p bells-fuzz
    RUSTFLAGS="" cargo test --locked -p bells-fuzz --features bells/portable

# Fuzz `${target}`, passing extra arguments to `afl-fuzz`
run target *args: (run_afl "bells" "bells-fuzz" target rustflags "" ramdisk args)

# Build `${target}` for AFL++
build target: (build_afl "bells-fuzz" target rustflags "" ramdisk)

# Reduce the AFL++ queue of `${target}` into its corpus
reduce target: (build target) (reduce_from "bells" target ramdisk)
