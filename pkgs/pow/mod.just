# Recipes for dash-pow, run as `just pow::<recipe>`

import '../../contrib/crate.just'

crate := "dash-pow"
crates := "-p dash-pow -p dash-pow-ffi"
feat_disjoint := ""
feat_hidden := ""
feat_skip := "full"

mod ffi 'ffi/mod.just'
mod fuzz '../../fuzz/pow/mod.just'
