"""Headers that name the cfg of a build."""

load("@bazel_skylib//rules:expand_template.bzl", "expand_template")

def config_header(name, template, macros):
    """Writes a header that defines the macros whose conditions hold.

    Args:
      name: Name of the target.
      template: Header to fill in, whose name ends in `.in`. It holds an `#undef` for each macro.
      macros: The condition that defines each macro.
    """
    substitutions = {}
    for macro, condition in macros.items():
        substitutions = substitutions | select({
            condition: {"#undef " + macro: "#define " + macro},
            "//conditions:default": {},
        })
    expand_template(
        name = name,
        out = template.removesuffix(".in"),
        substitutions = substitutions,
        template = template,
    )
