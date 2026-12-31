"""Offers the cfg of a crate as a build flag."""

load("@bazel_skylib//lib:selects.bzl", "selects")
load("@bazel_skylib//rules:common_settings.bzl", "BuildSettingInfo")
load("//bazel/library:metadata.bzl", "manifest_of")

def _cfg_flag_impl(ctx):
    for value in ctx.build_setting_value:
        if value not in ctx.attr.values:
            fail("{}: no cfg `{}`, pick from {}".format(ctx.label, value, ", ".join(ctx.attr.values)))
    return [BuildSettingInfo(value = ctx.build_setting_value)]

_cfg_flag = rule(
    implementation = _cfg_flag_impl,
    attrs = {"values": attr.string_list(mandatory = True, doc = "Values the flag takes.")},
    build_setting = config.string_list(flag = True),
    doc = "A comma-separated list of values.",
)

def _enabled_by(features, feature):
    """Return the features of a manifest that enable `feature`, itself included."""
    found = [feature]
    for _ in features:
        found += [f for f, enabled in features.items() if f not in found and [e for e in enabled if e in found]]
    return found

def crate_cfg(name, crate, default, without = []):
    """Declares a flag for the cfg of `crate`, and a condition for each of its values.

    The values are the features in the manifest of the crate. A condition holds
    when the flag enables its value, directly or through another value.

    Args:
      name: Name of the flag.
      crate: Name of the crate, whose manifest `MODULE.bazel` lists.
      default: Values of the flag when a build does not set it.
      without: Values that the flag refuses.
    """
    features = {f: enabled for f, enabled in manifest_of(crate)["features"].items() if f not in without}
    _cfg_flag(
        name = name,
        build_setting_default = default,
        values = sorted(features),
        visibility = ["//visibility:public"],
    )
    for feature in features:
        native.config_setting(
            name = name + "_" + feature,
            flag_values = {":" + name: feature},
        )
        selects.config_setting_group(
            name = feature,
            match_any = [":" + name + "_" + f for f in _enabled_by(features, feature)],
            visibility = ["//visibility:public"],
        )

def enabled_cfg(crate, always = [], without = [], package = ""):
    """Return the values that a flag enables, as features of `crate`.

    Args:
      crate: Name of the crate.
      always: Features that every build enables.
      without: Values that the flag refuses.
      package: Package that calls `crate_cfg`, the current one by default.

    Returns:
      The features, selected by the conditions of the package.
    """
    enabled = [] + always
    for feature in manifest_of(crate)["features"]:
        if feature not in always + without:
            enabled += select({
                package + ":" + feature: [feature],
                "//conditions:default": [],
            })
    return enabled
