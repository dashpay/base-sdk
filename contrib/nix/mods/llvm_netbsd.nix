# NetBSD targets, built against the release sets, which have GCC's libstdc++

{ ldFor, sysrootNetbsd, ... }:

{
  # clang expects the unwinder in NetBSD's libc, but a release has it in
  # GCC's runtime.
  triples."x86_64-unknown-netbsd" = {
    clangTarget = "x86_64-unknown-netbsd${sysrootNetbsd.version}";
    flags = [
      "--sysroot=${sysrootNetbsd}"
      (ldFor "ld.lld")
      "-lgcc_s"
    ];
    cxxFlags = [ "-stdlib=libstdc++" ];
  };

  packages = [ ];
  env = { };
  resourcePaths = [ ];
}
