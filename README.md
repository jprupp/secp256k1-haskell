# secp256k1-haskell

[![Hackage](https://img.shields.io/hackage/v/secp256k1-haskell.svg)](https://hackage.haskell.org/package/secp256k1-haskell)
[![CI](https://github.com/jprupp/secp256k1-haskell/actions/workflows/ci.yml/badge.svg)](https://github.com/jprupp/secp256k1-haskell/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/jprupp/secp256k1-haskell/blob/master/LICENSE)

Haskell bindings to [libsecp256k1](https://github.com/bitcoin-core/secp256k1),
the C library Bitcoin Core uses for its elliptic curve cryptography. Use it to
sign and verify with ECDSA and BIP-340 Schnorr, tweak keys (BIP-32, BIP-341
Taproot), recover public keys from Bitcoin signed messages, and run the
ElligatorSwift key exchange of BIP 324.

It is the cryptographic base of [haskoin-core](https://github.com/jprupp/haskoin-core).
It does no hashing, address encoding or key derivation paths: those belong in
higher-level libraries. Links: [API documentation](https://hackage.haskell.org/package/secp256k1-haskell),
[changelog](https://github.com/jprupp/secp256k1-haskell/blob/master/CHANGELOG.md),
[issues](https://github.com/jprupp/secp256k1-haskell/issues).

- [Install](#install)
- [Quick start](#quick-start)
- [Using it](#using-it)
- [Design](#design)
- [Differences from Bitcoin Core](#differences-from-bitcoin-core)
- [Security notes](#security-notes)
- [Modules](#modules)
- [Development](#development)

## Install

You need [libsecp256k1](https://github.com/bitcoin-core/secp256k1) 0.4.0 or
later (0.2.0 with the `ellswift` flag off), built with its recovery module, and
`pkg-config`:

```sh
sudo apt-get install libsecp256k1-dev pkg-config    # Debian, Ubuntu
sudo dnf install libsecp256k1-devel pkgconf         # Fedora
brew install secp256k1 pkg-config                   # macOS
nix-shell -p secp256k1 pkg-config                   # Nix
pkg-config --modversion libsecp256k1                # check: 0.4.0 or later
```

If your distribution's version is older (Debian 12 and Ubuntu 24.04 ship
0.2.0), turn the `ellswift` flag off or build the library from source with `./autogen.sh && ./configure --enable-module-recovery && make &&
sudo make install`.

Then add the package to your project. With Cabal, list `secp256k1-haskell` in
`build-depends` and run `cabal update && cabal build`. With Stack, list it in
your `.cabal` or `package.yaml`, and add it to `extra-deps` of `stack.yaml` if
your snapshot lacks it:

```yaml
extra-deps:
  - secp256k1-haskell-3.1.2
```

### Package flags

Both flags are on by default. Turn one off when your libsecp256k1 lacks the
module (`stack build --flag secp256k1-haskell:-NAME` or `cabal build -f -NAME`).

| Flag        | Module it builds           | Needs libsecp256k1                                              |
| ----------- | -------------------------- | --------------------------------------------------------------- |
| `recovery`  | `Crypto.Secp256k1.Recovery` | built with `--enable-module-recovery` (distribution packages are) |
| `ellswift`  | `Crypto.Secp256k1.EllSwift` | 0.4.0 or later (Ubuntu 24.04 ships 0.2.0)                         |

## Quick start

```haskell
{-# LANGUAGE OverloadedStrings #-}

import Crypto.Secp256k1

main :: IO ()
main = do
  -- Hex literals go through IsString, which validates them.
  let key = "c7e5a2b4f4c5d7e8a9b0c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f70" :: SecKey
      hash = "4b688df40bcedbe641ddb16ff0a1842d9c67ea1c3bf63f3e0471baa664531d1a" :: Msg
      pub = derivePubKey key

  -- ECDSA
  print (verifySig pub (signMsg key hash) hash)

  -- BIP-340 Schnorr, with fresh auxiliary randomness
  schnorr <- signSchnorrIO key hash
  print (verifySchnorr pub schnorr hash)

  -- Round trip through the standard encoding
  let Just pub' = importPubKey (exportPubKey True pub)
  print (pub == pub')
```

It prints `True` three times.

## Using it

### Values

Each type holds only valid values. The raw constructors are hidden: use these
functions to build them.

| Type         | What it holds                                  | Built with                                  |
| ------------ | ---------------------------------------------- | ------------------------------------------- |
| `SecKey`     | 32-byte number from 1 to n − 1                 | `secKey`, `IsString`                        |
| `PubKey`     | a point on the curve                           | `importPubKey`, `derivePubKey`              |
| `Msg`        | a 32-byte hash                                 | `msg`                                       |
| `Sig`        | ECDSA signature, both parts from 1 to n − 1    | `signMsg`, `importSig`, `importCompactSig`  |
| `CompactSig` | 64 bytes, r ‖ s                                | `exportCompactSig`, `compactSig`            |
| `SchnorrSig` | 64-byte BIP-340 signature                      | `signSchnorr`, `schnorrSig`                 |
| `Tweak`      | 32-byte number from 0 to n − 1                 | `tweak`                                     |
| `RecSig`     | ECDSA signature with its recovery id           | `signRecMsg`, `importCompactRecSig`         |

n is the order of the curve. Every import returns `Maybe`, so malformed input
is handled in one place.

`x.get` (with `OverloadedRecordDot`) gives the bytes of a value, but for
`PubKey` and `Sig` these are libsecp256k1's internal layout: never send them.
Serialize with `exportPubKey` (SEC1, 33 or 65 bytes), `exportSig` (DER, as in
Bitcoin transactions) and `exportCompactSig`. `Show`, `Read` and `IsString` use
hex of a standard encoding. `Show` of a `SecKey` prints `SecKey <redacted>`.

### Sign and verify

The library signs 32-byte hashes, not messages. Which hash to use is part of
your protocol (Bitcoin transactions use double SHA-256 of a serialization,
BIP-340 uses tagged hashes). Signing is deterministic, so there is no random
number generator to get wrong.

```haskell
let Just m = msg hashBytes
    s = signMsgLowR key m          -- signMsg for plain RFC 6979

verified = fromMaybe False $ do
  pub <- importPubKey pubBytes
  s <- importSig derBytes
  m <- msg hashBytes
  return (verifySig pub (normalizeSig s) m)
```

`verifySig` accepts only lower-S signatures. Apply `normalizeSig` when the
signature may come from software that does not produce them, such as old
Bitcoin transactions. Leave it out where your protocol requires lower-S, as
Bitcoin's relay rules do. `isLowS` and `isLowR` test a signature.

### Schnorr (BIP-340)

```haskell
sig <- signSchnorrIO key m                  -- fresh auxiliary randomness
let ok = verifySchnorr pub sig m
    xonly = exportXOnlyPubKey pub           -- 32 bytes, as BIP-340 publishes keys
```

`signSchnorr` is deterministic; `signSchnorrIO` mixes fresh randomness into the
nonce, as BIP-340 recommends against fault attacks; `signSchnorrWithAux` takes
the randomness from you. All of them verify the signature before returning it.

### Key tweaking and Taproot

```haskell
let Just t = tweak tweakBytes
    Just childKey = tweakAddSecKey parentKey t
    Just childPub = tweakAddPubKey parentPub t
-- derivePubKey childKey == childPub

let Just outputKey = tweakAddXOnlyPubKey internalKey t      -- BIP-341
    Just outputSecKey = tweakAddXOnlySecKey internalSecKey t
```

This is the operation behind BIP-32 derivation (the tweak comes from an HMAC of
the chain code, which haskoin-core computes). `tweakMulSecKey`, `tweakMulPubKey`,
`tweakNegate` and `combinePubKeys` cover the other group operations. Computing
a Taproot tweak, a tagged hash of the key and the script tree, is up to you.

### Bitcoin signed messages

```haskell
import Crypto.Secp256k1.Recovery

let r = signRecMsg key m
    (compact, recId) = exportCompactRecSig r
-- The 65-byte message signature is a header byte (27 + recId, plus 4 for a
-- compressed key) followed by the 64 compact bytes.
recover r m    -- Just the signer's PubKey
```

### ElligatorSwift and BIP 324

```haskell
import Crypto.Secp256k1.EllSwift

ours <- ellSwiftCreateIO key    -- 64 random-looking bytes to send
-- The initiator of the connection is party A, the responder party B.
let secret = ellSwiftXdhBip324 ours theirs key PartyA    -- 32 bytes
```

`ellSwiftDecode` gives the `PubKey` behind an encoding. The exchange is
unauthenticated: it stops a passive observer, not a man in the middle.

### Testing with QuickCheck

`SecKey`, `Msg` and `Tweak` have `Arbitrary` instances:

```haskell
prop_roundTrip :: SecKey -> Msg -> Bool
prop_roundTrip key m = verifySig (derivePubKey key) (signMsg key m) m
```

## Design

- **Valid by construction.** Smart constructors and imports check every value
  where it enters the program. A `PubKey` is always on the curve.
- **Never abort.** libsecp256k1 calls `abort()` on an illegal argument, which
  kills the whole Haskell process. This package replaces that callback, so a
  bad argument becomes `Nothing`, `False` or an exception.
- **Pure where the mathematics is pure.** Signing, verifying and tweaking are
  pure functions. Only operations that need fresh randomness run in `IO`.
- **Errors.** Parsing and constructing return `Maybe`, and so does arithmetic
  that can fail (a tweak that cancels a key). Signing cannot fail. A value of
  the wrong length built with a raw internal constructor raises an exception.

### Contexts

libsecp256k1 wants a context object in every call. It holds the error callback
and the random blinding values that protect secret key operations against side
channels. No function of this package takes one. The package keeps one global
context:

- **Created on first use**, once per process, even when several threads arrive
  together. The first call is slower: it creates the context and reads 32 bytes
  from the operating system's secure random source.
- **Randomized once**, with those bytes, before anything uses it. Blinding
  changes how the computation runs, not its results.
- **Never changed again.** It is only read, so any number of threads can use
  it without a lock. Randomizing it again while another thread signs would be a
  data race in the C library, so there is no function for it, and the context
  sits in a hidden module.
- **Never destroyed.**

The trade-off: no context per thread, and no re-randomizing during a long run.
The [changelog](https://github.com/jprupp/secp256k1-haskell/blob/master/CHANGELOG.md)
explains how to migrate from versions before 3.0.0.

## Differences from Bitcoin Core

| Topic                      | This package                                  | Bitcoin Core                      |
| -------------------------- | --------------------------------------------- | --------------------------------- |
| ECDSA nonce                | `signMsg`: plain RFC 6979                     | grinds for a low R                |
| Low-R signatures           | `signMsgLowR`: same grinding, same signatures | the default since 0.17            |
| High-S signatures          | `verifySig` refuses them; use `normalizeSig`  | normalizes before verifying       |
| Verify after ECDSA signing | no                                            | yes, as a precaution              |
| Taproot tweak when signing | a separate step: `tweakAddXOnlySecKey`        | built into Schnorr signing        |
| Message signatures         | `signRecMsg`, no grinding                     | the same, so signatures are equal |

## Security notes

- **Secret keys stay in memory.** A `SecKey` is an ordinary `ByteString`. The
  garbage collector may copy it, and nothing clears it. If your threat model
  includes an attacker reading process memory, keep keys in a hardware device.
- **`Show` redacts secret keys**, so a record holding a key can go in a log
  line. `get` still gives the bytes, and `Read` and `IsString` parse hex, so a
  key you write out yourself is yours to protect.
- **A valid signature only proves what was signed.** Your protocol must hash
  the right data.
- **Keep libsecp256k1 up to date.** Security fixes land in the C library; this
  package only binds it.

## Modules

| Module                        | Contents                                              |
| ----------------------------- | ----------------------------------------------------- |
| `Crypto.Secp256k1`            | keys, ECDSA, Schnorr, tweaks                          |
| `Crypto.Secp256k1.Recovery`   | recoverable signatures and public key recovery        |
| `Crypto.Secp256k1.EllSwift`   | ElligatorSwift encodings and the BIP 324 exchange     |
| `Crypto.Secp256k1.Internal.*` | raw constructors and helpers; no stability promise    |

The exposed internal modules are `Base`, `Recovery`, `EllSwift`, `ForeignTypes`
and `Util`. The modules that hold or create the context, and those that bind the
C functions (all of which take a context), are hidden, so nothing a program can
import makes, takes or names a context.

## Development

The `stack.yaml` and the Nix flake that build this package are in
[jprupp/haskoin](https://github.com/jprupp/haskoin), which has every package of the
project as a submodule, this one in `repos/secp256k1-haskell`. In a clone of it:

```sh
stack test secp256k1-haskell                                       # build and test with Stack
nix build '.?submodules=1#secp256k1-haskell'                       # the library
nix build '.?submodules=1#checks.x86_64-linux.secp256k1-haskell'   # the same, with its tests run in Nix's sandbox
nix develop '.?submodules=1#secp256k1-haskell'                     # a shell with GHC and the dependencies
```

[haskell-dev](https://github.com/jprupp/tools) is the everyday tool: in the folder of this package, `haskell-dev build`,
`haskell-dev test` and `haskell-dev docs` run Cabal in that shell, compiling only what changed; `--stack` runs one of
them with Stack instead.

Nix sees only files that git knows: `git add -N` a new file before building. The flake names the project's binary
cache, `https://packages.haskoin.com/nix`; Nix uses it for a user it trusts, or with `--accept-flake-config`.

CI runs Stack with the system's library.

`package.yaml` is the source of the package description; change it, not the
`.cabal` file that [hpack](https://github.com/sol/hpack) generates. The tests
in `test/` use [hspec](https://hspec.github.io/) and QuickCheck, with published
vectors from RFC 6979, Bitcoin Core and the BIPs.

### Contributing

Pull requests are welcome. Add tests for the behaviour you change, with
published vectors where they exist. Keep the documentation in step with the
code, as the `CLAUDE.md` of
[jprupp/haskoin](https://github.com/jprupp/haskoin) describes, and describe the change in `CHANGELOG.md`
([Keep a Changelog](https://keepachangelog.com/en/1.0.0/)).

## Related projects

- [haskoin-core](https://github.com/jprupp/haskoin-core): Bitcoin keys,
  addresses, transactions and PSBTs, built on this package.
- [libsecp256k1](https://github.com/bitcoin-core/secp256k1): the C library
  underneath.

## License

[MIT](https://github.com/jprupp/secp256k1-haskell/blob/master/LICENSE).
