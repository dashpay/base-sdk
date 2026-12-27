# FreeBSD targets, built against the base system, which has its own libc++

{ ldFor, sysrootFreebsd, ... }:

let
  # clang picks headers and startup files by the release the triple names.
  target = arch: {
    clangTarget = "${arch}-unknown-freebsd${sysrootFreebsd.${arch}.version}";
    flags = [
      "--sysroot=${sysrootFreebsd.${arch}}"
      (ldFor "ld.lld")
    ];
    cxxFlags = [ ];
  };
in
{
  triples = {
    "aarch64-unknown-freebsd" = target "aarch64";
    "x86_64-unknown-freebsd" = target "x86_64";
  };

  packages = [ ];
  env = { };
  resourcePaths = [ ];
}
