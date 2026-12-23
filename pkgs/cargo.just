# Flags `cargo hack` takes in the root and crate justfiles, after the crates.

each := "--exclude-features default --each-feature"
powerset := "--exclude-features default --feature-powerset"
pairs := "--exclude-features default --feature-powerset --depth 2"
