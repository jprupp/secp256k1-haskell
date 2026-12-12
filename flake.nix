{
  description = "secp256k1-haskell built with Nix, for its tests and documentation";

  # The binary cache of the project, named in every flake of jprupp's
  # Haskell packages. Nix takes these settings only from a user that the
  # machine trusts and who accepts them, or from nix.conf (haskoin-store's
  # docs/nix.md, "The binary cache for development").
  nixConfig = {
    extra-substituters = [ "https://packages.haskoin.com/nix" ];
    extra-trusted-public-keys = [ "packages.haskoin.com-1:CAHD+6SfMfX9ecXXerqQDPUqBn/xLzjcTqecq9eI/eg=" ];
  };

  inputs = {
    # the nixpkgs of haskoin-store's flake, so that both share their builds
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  };

  outputs = { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      # x86_64-linux is the one built and tested; aarch64-linux evaluates
      systems = [ "x86_64-linux" "aarch64-linux" ];
      perSystem = lib.genAttrs systems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          hl = pkgs.haskell.lib.compose;
          # what nixpkgs lacks of stack.yaml, and the package itself
          overlay = final: prev:
            let
              hackage = pkg: ver: sha256: final.callHackageDirect { inherit pkg ver sha256; } { };
              # a revision of Hackage: the hash of the revised .cabal
              revised = revision: cabal: hl.overrideCabal { inherit revision; editedCabalFile = cabal; };
              # cabal2nix takes the C library libsecp256k1 for the old
              # Haskell binding of that name: name the C library
              c = { secp256k1 = pkgs.secp256k1; };
            in {
              # Nix runs the tests of the package in its build (doCheck, the
              # default of nixpkgs). The source is only what the build and the
              # tests read, so that a change of the README builds nothing.
              secp256k1-haskell = final.callCabal2nix "secp256k1-haskell" testSource c;
            };
          librarySource = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./secp256k1-haskell.cabal
              ./LICENSE
              ./src
              ./cbits
              # extra-doc-files: Cabal's haddock wants them
              ./CHANGELOG.md
              ./README.md
            ];
          };
          # and the tests
          testSource = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              (lib.fileset.fromSource librarySource)
              ./test
            ];
          };
          hs = pkgs.haskellPackages.extend overlay;

          # The outputs of haskell-dev's Nix mode (nix/haskell-dev.nix).
          # jailbreak drops the upper bounds of the tests, which may name
          # the versions of Stack's snapshot, newer than those of nixpkgs.
          dev = import ./nix/haskell-dev.nix { inherit lib; inherit (pkgs) haskell; } {
            package = hs.secp256k1-haskell;
            source = testSource;
            jailbreak = true;
          };
        in {
          packages = {
            secp256k1-haskell = hs.secp256k1-haskell;
            default = hs.secp256k1-haskell;
            inherit (dev) dev-tests release-tests docs;
          };
          # `nix flake check` builds the package, so it runs the tests
          checks.default = hs.secp256k1-haskell;
        });
    in {
      packages = lib.mapAttrs (_: s: s.packages) perSystem;
      checks = lib.mapAttrs (_: s: s.checks) perSystem;
    };
}
