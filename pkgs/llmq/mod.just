# Recipes for dash-llmq, run as `just llmq::<recipe>`

import '../../contrib/crate.just'

crate := "dash-llmq"
crates := "-p dash-llmq"
feat_disjoint := ""
feat_hidden := ""
feat_skip := "full portable"
