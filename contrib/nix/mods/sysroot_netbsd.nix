# NetBSD's own headers and libraries, from the sets of a release

{ pkgs }:

let
  # A release past its support moves to the archive.
  set =
    name: sha256:
    pkgs.fetchurl {
      name = "netbsd-${name}.tar.xz";
      urls = [
        "https://cdn.netbsd.org/pub/NetBSD/NetBSD-10.2/amd64/binary/sets/${name}.tar.xz"
        "https://archive.netbsd.org/pub/NetBSD-archive/NetBSD-10.2/amd64/binary/sets/${name}.tar.xz"
      ];
      inherit sha256;
    };

  # The first has shared libraries and the link to the headers of the machine,
  # the second every header and static library.
  base = set "base" "e1a9fff0d14140f5914a4052d02eb1a5aff6fc32b89637c84cefd550edfdba46";
  comp = set "comp" "c350a693c35bb9acddd4fe064d7fba25e2da8a8374cff045a7c3e3e6e488a331";
in
# The oldest release NetBSD supports, as a later one runs what is built
# against it. The tree holds target binaries, which the fixup phase would
# treat as the host's own.
pkgs.stdenvNoCC.mkDerivation {
  pname = "netbsd-sysroot";
  version = "10.2";
  dontConfigure = true;
  dontBuild = true;
  dontFixup = true;
  unpackPhase = ''
    runHook preUnpack
    mkdir -p "$out"
    tar --xz -xf ${base} -C "$out" ./lib ./usr/include/machine ./usr/lib
    tar --xz -xf ${comp} -C "$out" ./usr/include ./usr/lib
    # A static program asks for the unwinder by its shared name as well.
    echo "GROUP ( -lgcc_eh -lgcc )" > "$out/usr/lib/libgcc_s.a"
    runHook postUnpack
  '';
  installPhase = "true";
}
