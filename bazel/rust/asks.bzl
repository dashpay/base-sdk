"""Holds a build to the features that crates ask of each other."""

load("//bazel/library:metadata.bzl", "manifest_of")

_OfferedInfo = provider("The features a crate is built with.", fields = ["features"])

def _offered_impl(_target, ctx):
    return [_OfferedInfo(features = getattr(ctx.rule.attr, "crate_features", []))]

_offered = aspect(implementation = _offered_impl)

def _asks_met_impl(ctx):
    asks = [ask for feature in [""] + ctx.attr.crate_features for ask in ctx.attr.asks.get(feature, [])]
    for dep in ctx.attr.deps:
        wanted = [ask.partition("/")[2] for ask in asks if ask.startswith(dep.label.name + "/")]
        missing = {feature: None for feature in wanted if feature not in dep[_OfferedInfo].features}
        if missing:
            fail("`{}` needs {} of `{}`, which this build leaves out".format(
                ctx.attr.crate,
                ", ".join(["`{}`".format(feature) for feature in sorted(missing)]),
                dep.label.name,
            ))
    return [DefaultInfo()]

_asks_met = rule(
    implementation = _asks_met_impl,
    attrs = {
        "asks": attr.string_list_dict(doc = "What each feature of the crate asks of its dependencies."),
        "crate": attr.string(mandatory = True, doc = "Name of the crate."),
        "crate_features": attr.string_list(doc = "Features the crate is built with."),
        "deps": attr.label_list(aspects = [_offered], doc = "Workspace crates it depends on, named as in Cargo."),
    },
    doc = "Refuses a build in which a dependency lacks a feature that the manifest of a crate asks for.",
)

def asks_met(name, crate, crate_features, deps):
    """Declares a target that fails unless `deps` have what `crate` asks of them.

    Args:
      name: Name of the target, which the crate depends on.
      crate: Name of the crate, whose manifest `MODULE.bazel` lists.
      crate_features: Features the crate is built with.
      deps: Workspace crates it depends on, named as in Cargo.
    """
    _asks_met(
        name = name,
        asks = manifest_of(crate)["asks"],
        crate = crate,
        crate_features = crate_features,
        deps = deps,
    )

def asked_features(crate, of):
    """Return the features that every build of `crate` asks of the crate `of`."""
    return [ask.partition("/")[2] for ask in manifest_of(crate)["asks"][""] if ask.startswith(of + "/")]
