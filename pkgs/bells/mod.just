# Recipes for bells, run as `just bells::<recipe>`

import '../../contrib/crate.just'

crate := "bells"
crates := "-p bells"
feat_disjoint := ""
# `__k24` is the family without a curve, which the features of the curves enable
feat_hidden := "__k24"
feat_skip := "full"

mod fuzz '../../fuzz/bells/mod.just'
