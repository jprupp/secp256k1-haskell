{
  description = "secp256k1-haskell built with Nix, for its tests and documentation";

  # The binary cache of the project (haskoin-store's docs/nix.md, "The binary
  # cache for development"). Nix reads it only from the flake itself.
  nixConfig = {
    extra-substituters = [ "https://packages.haskoin.com/nix" ];
    extra-trusted-public-keys = [ "packages.haskoin.com-1:CAHD+6SfMfX9ecXXerqQDPUqBn/xLzjcTqecq9eI/eg=" ];
  };

  inputs = {
    # the nixpkgs of haskoin-store's flake, so that both share their builds
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    # lib.haskellFlake, which makes the outputs
    tools.url = "github:jprupp/tools";
  };

  outputs = { self, nixpkgs, tools }: tools.lib.haskellFlake {
    inherit nixpkgs;
    name = "secp256k1-haskell";
    root = ./.;
    library = [
      ./src
      ./cbits
      # extra-doc-files: Cabal's haddock wants them
      ./CHANGELOG.md
      ./README.md
    ];
    tests = [ ./test ];
    perSystem = pkgs: {
      # cabal2nix takes libsecp256k1 for the old Haskell binding of that name
      cabalArgs = { secp256k1 = pkgs.secp256k1; };
      cabalTools = hs: [ hs.hspec-discover ];
    };
  };
}
