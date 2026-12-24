# Recipes for dash-p2p-core, run as `just p2p_core::<recipe>`

import '../../contrib/crate.just'

crate := "dash-p2p-core"
crates := "-p dash-p2p-core"
feat_disjoint := ""
feat_hidden := ""
feat_skip := "full portable"
