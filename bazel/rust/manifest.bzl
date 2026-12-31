"""Reads the package fields and features of crates from their manifests."""

def _package_field(text, key, manifest):
    """Return the string `key` holds under `[package]` in `text`, or None."""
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
    return None

def _table(text, name):
    """Return the entries of the table `name` in `text`, each value on one line."""
    section, key, value, entries = "", "", "", {}
    for line in text.splitlines():
        line = line.partition("#")[0].strip()
        if not key and line.startswith("["):
            section = line
        elif section == "[" + name + "]" and line:
            if not key:
                key, _, line = [part.strip() for part in line.partition("=")]
            value += line
            if value.count("[") == value.count("]") and value.count("{") == value.count("}"):
                entries[key] = value
                key, value = "", ""
    return entries

def _strings(text):
    """Return the quoted strings in `text`."""
    return text.split("\"")[1::2]

def _asks(text):
    """Return what each feature in `text` asks of other crates, as `crate/feature`."""
    asks = {feature: [
        item.replace("?/", "/")
        for item in _strings(value)
        if "/" in item
    ] for feature, value in _table(text, "features").items()}

    # The empty key holds what every build of the crate asks for.
    return asks | {"": [
        dep + "/" + feature
        for dep, value in _table(text, "dependencies").items()
        for feature in _strings(value.partition(" features = [")[2].partition("]")[0])
    ]}

def _features(text):
    """Return what each feature in `text` enables of its own crate."""
    return {
        feature: [item for item in _strings(value) if ":" not in item and "/" not in item]
        for feature, value in _table(text, "features").items()
    }

def _check_description(description, manifest):
    """Fail on a character a resource script or pkg-config would alter."""
    for c in description.elems():
        # Printable ASCII runs from the space to the tilde.
        if c < " " or c > "~" or c in "\"\\":
            fail("{}: `description` holds {}, which a resource script cannot quote".format(manifest, repr(c)))
        if c in "#$":
            fail("{}: `description` holds {}, which pkg-config expands".format(manifest, repr(c)))

def _crate_manifests_impl(rctx):
    crates = {}
    for manifest in rctx.attr.manifests:
        # Reading a label watches it, so an edit to the manifest refetches.
        text = rctx.read(manifest)
        fields = {key: _package_field(text, key, manifest) for key in ("description", "name", "version")}
        name = fields.pop("name")
        if name in crates:
            fail("{}: another manifest also names `{}`".format(manifest, name))
        crates[name] = {key: value for key, value in fields.items() if value} | {
            "asks": _asks(text),
            "features": _features(text),
        }
        _check_description(crates[name].get("description", ""), manifest)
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
    doc = "Exposes `CRATES`, each crate's package fields and features keyed by its name.",
)
