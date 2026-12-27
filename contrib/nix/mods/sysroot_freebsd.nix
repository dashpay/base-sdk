# FreeBSD's own headers and libraries, from the base system of a release

{ pkgs }:

let
  # The oldest release FreeBSD supports, as a later one runs what is built
  # against it. A release past its support moves to the archive. The tree
  # holds target binaries, which the fixup phase would treat as the host's own.
  sysroot =
    arch: sha256:
    pkgs.stdenvNoCC.mkDerivation {
      pname = "freebsd-sysroot";
      version = "14.4";
      src = pkgs.fetchurl {
        name = "freebsd-base.txz";
        urls = [
          "https://download.freebsd.org/releases/${arch}/14.4-RELEASE/base.txz"
          "http://ftp-archive.freebsd.org/pub/FreeBSD-Archive/old-releases/${arch}/14.4-RELEASE/base.txz"
        ];
        inherit sha256;
      };
      dontConfigure = true;
      dontBuild = true;
      dontFixup = true;
      unpackPhase = ''
        runHook preUnpack
        mkdir -p "$out"
        tar --xz -xf "$src" -C "$out" ./lib ./usr/include ./usr/lib
        runHook postUnpack
      '';
      installPhase = "true";
    };
in
{
  aarch64 = sysroot "arm64/aarch64" "c456bf75ee3d0b4da0b0b527402b0a9e61497f02756b2cc5801b51e80b3f90c4";
  x86_64 = sysroot "amd64" "769f60a6eea2938ad6b7943cfbcc17dfaf7d1f7ba59a32b869a00349302df853";
}
