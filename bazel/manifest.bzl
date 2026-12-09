"""Crate manifests, and the manifests of the C libraries over them.

A library's pkg-config definition restates the name, description and version
its crate's `Cargo.toml` holds.
"""

load(":chars.bzl", "ASCII_PKGCONFIGSAFE")

def _package_field(text, key, manifest):
    """Return the string `key` holds under `[package]` in `text`."""
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[package]" and line.partition("=")[0].strip() == key:
            value = line.partition("=")[2].strip()
            if len(value) < 2 or value[0] != "\"" or value[-1] != "\"" or "\"" in value[1:-1]:
                fail("{}: `{}` is not a literal string".format(manifest, key))
            return value[1:-1]
    fail("{}: `[package]` has no `{}`".format(manifest, key))

def _check_description(description, manifest):
    """Fail on a character pkg-config would alter."""
    for c in description.elems():
        if c not in ASCII_PKGCONFIGSAFE:
            fail("{}: `description` holds {}, which pkg-config expands".format(manifest, repr(c)))

def _crate_manifests_impl(rctx):
    crates = {}
    for manifest in rctx.attr.manifests:
        # Reading a label watches it, so an edit to the manifest refetches.
        text = rctx.read(manifest)
        name = _package_field(text, "name", manifest)
        if name in crates:
            fail("{}: another manifest also names `{}`".format(manifest, name))
        crates[name] = {
            key: _package_field(text, key, manifest)
            for key in ("description", "version")
        }
        _check_description(crates[name]["description"], manifest)
    rctx.file("BUILD.bazel", "")
    rctx.file("manifests.bzl", "CRATES = {}\n".format(json.encode_indent(crates, indent = "    ")))
    return rctx.repo_metadata(reproducible = True)

crate_manifests = repository_rule(
    implementation = _crate_manifests_impl,
    attrs = {
        "manifests": attr.label_list(
            allow_files = ["Cargo.toml"],
            mandatory = True,
            doc = "Manifests of the crates to expose.",
        ),
    },
    doc = "Exposes `CRATES`, each crate's description and version keyed by its name.",
)

def pkg_config(crate, lib, manifest, libs_private):
    """Return the lines of the pkg-config definition of `lib`.

    `manifest` is the entry of `crate` in `CRATES`. `libs_private` lists the
    system libraries a static link adds.
    """
    return [
        "prefix=${pcfiledir}/../..",
        "includedir=${prefix}/include",
        "libdir=${prefix}/lib",
        "",
        "Name: " + crate,
        "Description: " + manifest["description"],
        "Version: " + manifest["version"],
        "Cflags: -I${includedir}",
        "Libs: -L${libdir} -l" + lib,
        "Libs.private: " + libs_private,
        "",
    ]
