# Native packages sourced from the Nix Packages collection (nixpkgs)

{ pkgs, llvm }:

let
  # nixpkgs builds `zensical` against its own interpreter, which lacks
  # `pygments-styles`, needs to be supplied manually.
  pygmentsStyles = pkgs.python3Packages.buildPythonPackage {
    pname = "pygments-styles";
    version = "0.3.0";
    format = "wheel";

    src = pkgs.fetchurl {
      url = "https://files.pythonhosted.org/packages/8f/64/7e0266f0c541e26df86c31d2add9be3dd9914ae83785ce0aba7cbb693667/pygments_styles-0.3.0-py3-none-any.whl";
      hash = "sha256-xsRemTnrdZA0W8kIQRO6xGxF8SsAnRNCK+AugOhKA0w=";
    };

    dependencies = [ pkgs.python3Packages.pygments ];
  };

  zensical = pkgs.zensical.overridePythonAttrs (old: {
    dependencies = old.dependencies ++ [ pygmentsStyles ];
  });

  # nixpkgs' wrapper hands its own libc++ to clang-tidy, which finds the pinned
  # macOS SDK's as well. Mixing the two fails, so the SDK's is left out.
  clangTools =
    if !pkgs.stdenv.hostPlatform.isDarwin then
      llvm.clang-tools
    else
      pkgs.symlinkJoin {
        name = "clang-tools";
        paths = [ llvm.clang-tools ];
        nativeBuildInputs = [ pkgs.makeWrapper ];
        postBuild = ''
          rm "$out/bin/clang-tidy"
          makeWrapper ${llvm.clang-tools}/bin/clang-tidy "$out/bin/clang-tidy" \
            --add-flags --extra-arg-before=-nostdinc++
        '';
      };
in
{
  packages = [
    pkgs.cargo-deny
    pkgs.cargo-hack
    pkgs.cargo-llvm-cov
    pkgs.cargo-mutants
    pkgs.cargo-nextest
    pkgs.git
    pkgs.go
    pkgs.just
    pkgs.just-lsp
    pkgs.nixfmt
    pkgs.nodejs_24
    pkgs.pkg-config
    pkgs.wasm-pack

    # Packages synced with '.tools' from 'pyproject.toml'.
    clangTools
    pkgs.check-jsonschema
    pkgs.ruff
    pkgs.semgrep
    pkgs.taplo
    zensical
  ];
}
