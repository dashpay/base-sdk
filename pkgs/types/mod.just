# Recipes for dash-types and its marker macro, run as `just types::<recipe>`

import '../../contrib/crate.just'

crate := "dash-types"
crates := "-p dash-types -p dash-types-marker"
feat_disjoint := ""
feat_hidden := ""
feat_skip := "full"
