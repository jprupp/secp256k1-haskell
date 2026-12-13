# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/)
and this project adheres to the [Haskell Package Versioning Policy](https://pvp.haskell.org/),
in which the first two numbers together are the major version.

## [3.1.2] - Unreleased

### Added

- `flake.nix`, for the tests and the documentation with Nix: the package,
  whose build runs the tests, and a development shell (`nix develop`), in
  which `haskell-dev --nix` runs Cabal without Hackage.

### Removed

- Four unused bindings of the hidden module `Crypto.Secp256k1.Internal.ContextOps`:
  `none`, `verify`, `contextDestroyFunPtr` and `setErrorCallback`.
- The `.travis.yml` of the project, which CI replaced long ago.
- `contextClone` and `sign` of the hidden module
  `Crypto.Secp256k1.Internal.ContextOps` and `ecSecKeyVerify` of the hidden
  module `Crypto.Secp256k1.Internal.BaseOps`, which only their own tests
  called.
- The module `Paths_secp256k1_haskell` is no longer exposed: Cabal's
  generated module was listed among the exposed modules by mistake.

### Changed

- The lower bound of `base` is 4.16 (GHC 9.2), which the sources need; the
  test suite no longer lists `entropy` and `string-conversions`, and the
  generated `Paths_` module is left out of it.
- The test suite depends on the library instead of compiling its sources
  again, since no test reaches a hidden module now. It no longer needs
  `mtl` or `HUnit`.
- No dependency on `base16`, which the Linux distributions do not package.
  The hex of `Show`, `Read` and `IsString` of keys, signatures, messages,
  tweaks and ElligatorSwift encodings is read and written by a few lines of
  this package (`Crypto.Secp256k1.Internal.Util`), with the same behaviour:
  either case of digit is read, an odd number of digits or any other
  character is refused, and `show` writes lowercase hex between quotes.
  The tests check those edges. A project that builds with Stack no longer
  needs `base16-2.0` in its `extra-deps`.
- The tests no longer check the same code twice. The tests of the raw
  bindings that the public functions call went (parse and serialize keys
  and DER signatures, sign, verify, create a public key, tweak and combine
  keys): the public tests call those same bindings with the same vectors.
  No raw test stays. The three tests in parallel are one, over 64 values a
  case, and a value of each type checks its `Read` and its `IsString` in one
  property. Gone too: "is deterministic" of `signMsg` and `signRecMsg`,
  which compared a pure function with itself; the rejections by
  `verifySchnorr` of another key and another message, which the false
  vectors of BIP-340 cover; and the signing for a Taproot output key, which
  the seven vectors of BIP-341 cover.
- A property runs 10 cases instead of the 100 of QuickCheck, set once for
  the suite in `test/SpecHook.hs`; the edges are examples: the export and
  import of G and of -G (odd y), compressed and not, and the x-only form of
  -G. The suite takes a tenth of a second where it took six.
- No property restates a fixed vector or another test: those that the
  vectors of RFC 6979, Bitcoin Core and BIPs 340, 341 and 324 pin, the round
  trips that the parallel test runs, and libsecp256k1's own guarantees
  (lower S, recovery ids 0 and 1, rejection of another key or message) are
  gone; a zero tweak, a single key and a sum at infinity combined, zero
  added to -G as an x-only key and a key with a zero x became examples.
  174 examples where there were 232.

## [3.1.1] - 2026-12-02

### Changed
- Every dependency of the library has an upper bound, below its next major
  version as the Package Versioning Policy counts it, so that a release of a
  dependency that breaks its API cannot be picked by a solver unchecked.
  Cabal's check asked for them.
- `CHANGELOG.md` and `README.md` are in `extra-doc-files`, where Cabal wants
  documentation, instead of `extra-source-files`.
- The Haddock links to `PubKey`, `Sig`, `SecKey`, `Msg`, `Tweak`,
  `CompactSig`, `SchnorrSig`, `RecSig` and `EllSwift` name the type
  (`t'PubKey'`): each type has a constructor of the same name in the
  internal modules, which made every such link ambiguous.

## [3.1.0] - 2026-12-02

This release breaks the API: a record update of a value of the package no
longer compiles. It needs a major version: 3.1 is one under the Package
Versioning Policy.

### Added
- `Crypto.Secp256k1.EllSwift`: the ElligatorSwift encoding of public keys
  (`EllSwift`, `ellSwift`, `ellSwiftCreate`, `ellSwiftCreateIO`,
  `ellSwiftEncode`, `ellSwiftDecode`) and the x-only Diffie-Hellman exchange
  of BIP 324 (`Party`, `ellSwiftXdhBip324`), through the `ellswift` module of
  libsecp256k1, for the encrypted transport of the Bitcoin network. The
  internal module `Crypto.Secp256k1.Internal.EllSwift` has the raw
  constructor.
- The flag `ellswift`, on by default: the module needs libsecp256k1 0.4.0 or
  later, which the package then asks pkg-config for, so that an older
  library stops the build at the configure step with its version. Ubuntu
  24.04 ships 0.2.0, without it; turn the flag off there.
- Tests with every vector of BIP 324 that the API can reach: the 76 of
  `ellswift_decode_test_vectors.csv`, the 98 values of t of
  `xswiftec_inv_test_vectors.csv` (decoded back to x: the inverse map itself
  is not in the API of libsecp256k1), and the keys and shared secrets of the
  7 rows of `packet_encoding_test_vectors.csv`, copied into `test/data`.

### Changed
- `Msg`, `SecKey`, `PubKey`, `Sig`, `CompactSig`, `Tweak`, `SchnorrSig` and
  `RecSig` have no field `get`. `x.get` still gives the bytes, through an
  instance of `HasField` in `Crypto.Secp256k1.Internal.Base` and
  `Crypto.Secp256k1.Internal.Recovery`. The constructors were hidden so
  that every value is checked, but the field was exported, and a record
  update such as `key {get = bytes}` replaced the bytes with no check: a
  secret key of zeros, or a `PubKey` that is no point of the curve. Only an
  update, or an import list that names `SecKey (get)`, has to change:
  import the type alone.
- CI runs through the workflow that the Haskell packages of jprupp share in
  [jprupp/tools](https://github.com/jprupp/tools), with the check of
  `stack.yaml` for local paths (`check-stack-paths`) and the cache of the
  Nix build kept per release of nixpkgs.
- `scripts/format` is gone: `haskell-format`, from jprupp/tools, formats
  every Haskell file.

## [3.0.0] - 2026-11-15

The context is now global and no longer part of the API. This breaks every
program that uses the package, on purpose: see Migrating.

### Removed

- `Ctx`, `createContext`, `withContext`, `cloneContext` and `randomizeContext`
  are gone from `Crypto.Secp256k1`.
- The `Ctx` argument is gone from every function of `Crypto.Secp256k1` and
  `Crypto.Secp256k1.Recovery` that took one: `derivePubKey`, `importPubKey`,
  `exportPubKey`, `signMsg`, `signMsgLowR`, `verifySig`, `normalizeSig`,
  `isLowS`, `isLowR`, `importSig`, `exportSig`, `importCompactSig`,
  `exportCompactSig`, `tweakAddSecKey`, `tweakMulSecKey`, `tweakAddPubKey`,
  `tweakMulPubKey`, `combinePubKeys`, `tweakNegate`, `signSchnorr`,
  `signSchnorrWithAux`, `signSchnorrIO`, `verifySchnorr`,
  `importXOnlyPubKey`, `exportXOnlyPubKey`, `tweakAddXOnlyPubKey`,
  `tweakAddXOnlySecKey`, `signRecMsg`, `recover`, `convertRecSig`,
  `importCompactRecSig` and `exportCompactRecSig`. The other arguments keep
  their order, for example `signMsg :: SecKey -> Msg -> Sig` and
  `exportPubKey :: Bool -> PubKey -> ByteString`.
- The package no longer exposes anything that makes, takes or names a
  context. `Crypto.Secp256k1.Internal.Context`, `Crypto.Secp256k1.Internal.BaseOps`
  and `Crypto.Secp256k1.Internal.RecoveryOps` are hidden modules now, so the
  raw foreign imports and the bindings that create, clone, randomize and
  destroy contexts cannot be imported. `LCtx` and `CtxFlags` are gone from
  `Crypto.Secp256k1.Internal.ForeignTypes`. `Ctx`, `wrapContext` and
  `validationContext` no longer exist. There is no replacement: code that
  called the raw bindings with its own context uses the functions of
  `Crypto.Secp256k1` and `Crypto.Secp256k1.Recovery`.
- The functions of
  `Crypto.Secp256k1.Internal.Base` and `Crypto.Secp256k1.Internal.Recovery`
  lost their context argument too, including the helpers `signMsgWith`,
  `signSchnorrInternal`, `withXOnlyPubKey`, `withKeyPair` and
  `verifyFreshSignature`.

### Changed

- The package creates a single libsecp256k1 context the first time a function
  needs one, randomizes it once, and uses it for every call in the process.
  After its creation it is only read, so it is safe to use from any number of
  threads. It is never randomized again, because that modifies the context
  and is a data race with any thread that is using it, and it is never
  destroyed. It is kept in a hidden module, so no code outside the package
  can reach it.
- `Show`, `Read` and `IsString`, and `pubKey`, `sig` and `recSig`, use the
  global context instead of a separate one for validation.
- The test suite compiles the sources of the library itself instead of
  depending on the library, so that it can still test the raw bindings in the
  hidden modules.

### Migrating

- Delete the code that made a context: `createContext`, `withContext` and
  `cloneContext`, and any `Ctx` you kept in a record, a reader environment or
  a function argument.
- Delete the context argument from every call: `signMsg ctx key m` becomes
  `signMsg key m`.
- Delete calls to `randomizeContext`. There is no replacement: the context is
  randomized once, when it is created.
- What is no longer possible: a context per thread or per use, and
  re-randomizing during a long run. Results do not depend on either.

## [2.1.0] - 2026-11-07

### Changed

- `show` of a `SecKey` prints `SecKey <redacted>` instead of the key in hex,
  so that a record which holds a key and derives `Show` can be logged or put
  in an error message without revealing it. `Read` and `IsString` still parse
  hex, so `read (show key)` no longer gives the key back. Use `get` to write
  a key out.

## [2.0.1] - 2026-11-07

### Changed

- Documentation: the README explains the purpose and design of the bindings,
  with installation steps for every platform, a tutorial, a usage guide, the
  differences from Bitcoin Core and security notes. Every module, including
  the foreign imports, has Haddock, and the main module and key functions say
  why they work the way they do.
- CI builds, tests and documents the package with Stack, against the
  libsecp256k1 of Ubuntu and with `stack --nix`.
- Build with Stackage nightly-2026-11-07.

## [2.0.0] - 2026-11-03

This release follows a review of the bindings, including the changes of
1.8.0. The raw constructors are hidden, the text instances use standard
encodings, and more values are validated when they are built. Several
changes are breaking; see Changed.

### Changed

- The raw constructors of `SecKey`, `PubKey`, `Sig`, `CompactSig`,
  `SchnorrSig`, `Msg` and `Tweak`, and the `Ctx` constructor, are no longer
  exported from `Crypto.Secp256k1`. Build values with `secKey`, `pubKey`,
  `sig`, `compactSig`, `schnorrSig`, `msg`, `tweak` or the import functions.
  The `get` field is still exported. The constructors remain available from
  `Crypto.Secp256k1.Internal.Base`, without validation.
- `tweak` rejects numbers not below the curve order. `sig` rejects a zero
  component. `Read` and `IsString` follow.
- `Show`, `Read` and `IsString` for `PubKey` use the compressed SEC1 encoding
  in hex; `Read` and `IsString` also accept the uncompressed and hybrid
  encodings. The same instances for `Sig` use the compact encoding in hex.
  Before, they used the internal representation of libsecp256k1, which is not
  portable between platforms or library versions.
- `normalizeSig` is total: `Ctx -> Sig -> Sig`. It returns the lower-S form of
  any signature. Before, it returned `Nothing` for a signature that was
  already in that form.
- `importSig` and `importCompactSig` return `Nothing` for a signature with a
  zero component. libsecp256k1 parses a DER component that is not below the
  curve order as zero while reporting success, and such a signature can never
  verify.
- `tweakNegate` returns `Just` zero for a zero tweak.
- `combinePubKeys` raises an error for a raw key of the wrong length, as every
  other function does, instead of returning `Nothing`.
- `signSchnorr`, `signSchnorrWithAux` and `signSchnorrIO` verify the signature
  before returning it, as BIP-340 requires, and raise an error if that fails.
- The package requires libsecp256k1 0.2.0 or later through `pkg-config`. The
  Schnorr bindings of 1.8.0 already needed that version to link.

### Added

- ECDSA public key recovery, in the new module `Crypto.Secp256k1.Recovery`:
  `RecSig`, `recSig`, `signRecMsg`, `recover`, `convertRecSig`,
  `importCompactRecSig` and `exportCompactRecSig`, bound to the `recovery`
  module of libsecp256k1. `signRecMsg` gives the signatures of Bitcoin Core's
  message signing, and `recover` is what its message verification does. The
  package flag `recovery`, on by default, builds the module; turn it off for a
  libsecp256k1 built without `--enable-module-recovery`.
- `signMsgLowR` grinds the nonce until r is below 2^255, with the same extra
  nonce data as Bitcoin Core, so DER signatures are at most 70 bytes and are
  byte-for-byte the same as Bitcoin Core's.
- `isLowS` and `isLowR`.
- `Show`, `Read` and `IsString` instances for `CompactSig`.
- `Arbitrary` instance for `Tweak`.
- Documentation of the thread-safety rule of `randomizeContext`, of what
  `Show` prints for a `SecKey`, of the memory handling of secret keys, of the
  lower-S requirement of `verifySig`, of the x-only representation of BIP-340
  keys, and of the differences from Bitcoin Core.

### Fixed

- `importPubKey` and `exportPubKey` were documented as DER. The format is
  SEC1.
- `tweakMulPubKey` was documented as adding a multiple of the generator.
- Removed the unused `unliftio-core` dependency and unused imports. The
  library and the tests build with `-Wall` without warnings.

## [1.8.0] - 2026-11-03

### Added

- BIP-340 Schnorr signatures, built on the `schnorrsig` and `extrakeys`
  modules of libsecp256k1, which it enables by default since version 0.2.0:
  `SchnorrSig`, `schnorrSig`, `signSchnorr`, `signSchnorrWithAux`,
  `signSchnorrIO` and `verifySchnorr`. No build flag is needed.
- `importXOnlyPubKey` and `exportXOnlyPubKey` convert between `PubKey` and
  32-byte BIP-340 x-only public keys.
- `tweakAddXOnlyPubKey` and `tweakAddXOnlySecKey` add a BIP-341 Taproot tweak
  to a public key and to its secret key.

### Fixed

- `secKey` rejects zero and numbers not lower than the curve order, as
  `secp256k1_ec_seckey_verify` does. `Read` and `IsString` for `SecKey` follow.
- `pubKey` and `sig` reject bytes that are not a canonical internal
  representation of a point on the curve or of a signature with both
  components below the order. `Read` and `IsString` follow.
- An illegal argument no longer aborts the program. Contexts get a callback
  that makes libsecp256k1 return failure, so a zero `PubKey` built with the
  raw constructor gives `False`, `Nothing` or an exception.
- Functions raise an error for a `SecKey`, `PubKey`, `Sig`, `CompactSig`,
  `Msg` or `Tweak` of the wrong length built with the raw constructor, instead
  of letting libsecp256k1 read past the end of the buffer.
- `combinePubKeys` passes the key count as `size_t`, as the C function expects,
  and returns `Nothing` when a key is not a valid point, since
  `secp256k1_ec_pubkey_combine` does not check.
- Tweak functions write to a fresh buffer instead of mutating a `ByteString`
  in place.

## [1.7.0] - 2026-10-31

### Added

- Reinstated some functions removed by accident.

## [1.6.0] - 2026-10-31

### Removed

- No longer does this module expose the destroyContext function.
  Context is now only destroyed safely by the garbage collector.

## [1.5.1] - 2026-10-31

### Fixed

- This package is now compatible with base16 version 2.0.

## [1.5.0] - 2026-08-12

### Fixed

- Use seckey instead of privkey aliases.

## [1.4.6] - 2025-05-09

### Removed

- Removed more unnecessary file boilerplate.

## [1.4.5] - 2025-05-09

### Removed

- Removed unnecessary file boilerplate.

## [1.4.4] - 2025-05-09

### Changed

- Simplify author name.

## [1.4.3] - 2025-05-08

### Changed

- New home in github.com/jprupp rather than github.com/haskoin.

## [1.4.2] - 2024-12-10

### Changed

- Relax all upper-bound version restrictions in `package.yaml`.

## [1.4.1] - 2024-12-10

### Changed

- Relax version restriction on QuickCheck.

## [1.4.0] - 2024-08-28

### Removed

- Removed BIP-340 support. Fedora’s version of secp256k1 libraries do not have required symbols.

## [1.3.0] - 2024-08-28

### Added

- Added BIP-340 support.

## [1.2.0] - 2024-03-14

### Changed

- Make compatible with latest upstream LTS Haskell.

## [1.1.0] - 2023-11-01

### Changed

- Use ForeignPtr to allow the garbage collector manage the context object (Ctx).

## [1.0.1] - 2023-09-20

### Changed

- Reworked the structure of the Internal modules to allow having add-on packages for optional libsecp256k1 features.

## [1.0.0] - 2023-07-28

### Changed

- Context data structure must be created and passed explicitly.
- Field selectors are now short and duplicates are allowed.
- Use DuplicateRecordFields and OverloadedRecordDot language extensions.

## [0.6.1] - 2022-04-18

### Changed

- Bump version and LTS Haskell.
- Update dependencies.

## [0.6.0] - 2021-08-27

### Changed

- Remove all use of CPP.
- Depend on base16 instead of the old base16-bytestring package.
- Target ghc-9.0.1 compiler.

### Fixed

- Do not crash on bytestrings that are backed by null C pointers.

## [0.5.0] - 2020-10-16

### Changed

- Include version boundaries and other changes submitted by Emily Pillmore.

## [0.4.0] - 2020-07-23

### Changed

- Remove fragile ForeignPtr implementation in favor of just storing ByteStrings.
- Reuse memory instead of copying when possible.

## [0.3.1] - 2020-07-03

### Fixed

- Use unsafe calls in FFI.

## [0.3.0] - 2020-06-13

### Fixed

- Compiles with all flags now.

### Added

- Script to compile with all flags.

### Removed

- Remove ECDH support.
- Remove Schnorr support.
- Remove Recovery support.

## [0.2.5] - 2020-06-13

### Changed

- Reuse context aggressively.
- Generate context in a single thread.

### Fixed

- Memory deallocation bug.

## [0.2.4] - 2020-06-12

### Changed

- Update Cabal and package version.

## [0.2.3] - 2020-06-07

### Changed

- Return meaningful error upon encountering weird ret status from upstream code.

### Added

- Test parallel signature creation and verification.

## [0.2.2] - 2020-04-14

### Removed

- Hide tweak negation behind a flag for compatibility with Debian 9.

### Fixed

- Correct code that was not compiling with some flags enabled.

## [0.2.1] - 2020-04-10

### Changed

- Do not depend on hardcoded DER signatures in tests.

## [0.2.0] - 2020-04-10

### Added

- Support for ECDH APIs.
- Support for Schnorr APIs.

### Removed

- Enabling key recovery APIs need a flag.

## [0.1.8] - 2020-01-15

### Added

- Add missing `NFData` instances for some types.

## [0.1.7] - 2020-01-15

### Added

- Add `NFData` instances for all types.

## [0.1.6] - 2019-12-26

### Added

- Use `pkgconfig` for C library dependency.

## [0.1.5] - 2019-09-19

### Added

- Flag for ECDH bindings.

## [0.1.4] - 2018-10-25

### Changed

- Constrain imports to avoid clashes with a QuickCheck function.

## [0.1.3] - 2018-10-13

### Added

- Hashable instances for various types.

## [0.1.2] - 2018-09-10

### Changed

- Separate dependencies between library and tests.
- Remove `hspec` default to prevent problems with Nix.

### Removed

- Dependency to `cryptohash` not needed.

## [0.1.1] - 2018-09-10

### Changed

- Update changelog to reflect name and version change.
- Update to LTS Haskell 12.9.

## [0.1.0] - 2018-09-10

### Changed

- Name of package change from `secp256k1` to `secp256k1-haskell` to avoid Nix conflicts.
