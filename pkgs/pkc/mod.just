# Recipes for dash-pkc, run as `just pkc::<recipe>`

import '../../contrib/crate.just'

crate := "dash-pkc"
crates := "-p dash-pkc -p dash-pkc-ffi"
feat_disjoint := "eddsa mldsa mlkem slhdsa"
feat_hidden := ""
feat_skip := "full portable"

mod ffi 'ffi/mod.just'
