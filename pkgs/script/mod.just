# Recipes for dash-script, run as `just script::<recipe>`

import '../../contrib/crate.just'

crate := "dash-script"
crates := "-p dash-script"
feat_disjoint := ""
feat_hidden := ""
feat_skip := "full portable"
