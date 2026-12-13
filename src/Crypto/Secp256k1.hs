-- | ECDSA and BIP-340 Schnorr signatures on the secp256k1 curve, through
-- <https://github.com/bitcoin-core/secp256k1 libsecp256k1>.
--
-- Every value is checked where it enters the program, so a t'PubKey' is
-- always a point on the curve and a t'Sig' always well formed. A bad argument
-- never aborts the process: it gives 'Nothing', 'False' or an exception.
-- Signing, verifying and tweaking are pure; only operations that need fresh
-- randomness, such as 'signSchnorrIO', run in 'IO'. The README has the
-- examples and the design in full.
--
-- == Values
--
-- Every value is built through a smart constructor or an import function
-- that validates it, so a value of one of these types is always well formed:
--
-- * t'SecKey': a 32-byte big-endian number in the range 1 to n−1, where n is
--   the order of the curve ('secKey').
-- * t'PubKey': a point on the curve ('importPubKey' for the SEC1 encoding).
-- * t'Sig': a signature whose components are both in the range 1 to n−1
--   ('importSig' for DER, 'importCompactSig' for the compact encoding).
-- * t'Msg': a 32-byte hash ('msg').
-- * t'Tweak': a 32-byte big-endian number in the range 0 to n−1 ('tweak').
-- * t'SchnorrSig': a 64-byte BIP-340 signature ('schnorrSig' checks the
--   length, 'verifySchnorr' the values).
--
-- @x.get@ gives the bytes of a value, with @OverloadedRecordDot@. For
-- t'SecKey', t'Msg', t'Tweak', t'CompactSig' and t'SchnorrSig' these are the
-- standard big-endian bytes. For t'PubKey' and t'Sig' they are the internal
-- representation of libsecp256k1, which is opaque and not portable. Use
-- 'exportPubKey', 'exportSig' and 'exportCompactSig' to serialize those.
-- @get@ is not a field, so a record update cannot replace the bytes of a
-- value without the checks: see the instances of
-- "Crypto.Secp256k1.Internal.Base".
--
-- 'Show', 'Read' and 'Data.String.IsString' use hex of a standard encoding: compressed
-- SEC1 for t'PubKey', compact for t'Sig', and the plain bytes for the others.
-- The one exception is 'Show' for t'SecKey', which prints @SecKey \<redacted\>@
-- instead of the key, so that a key never reaches a log by accident. 'Read'
-- and 'Data.String.IsString' for t'SecKey' still parse hex.
--
-- The raw constructors are not exported from this module. They are in
-- "Crypto.Secp256k1.Internal.Base", which has no API stability guarantee.
--
-- == Schnorr signatures
--
-- BIP-340 public keys are x-only: the 32-byte x coordinate of a point whose
-- y coordinate is even. This module keeps them as t'PubKey' and converts with
-- 'importXOnlyPubKey' and 'exportXOnlyPubKey'. 'verifySchnorr' uses only the
-- x coordinate, so a key and its negation verify the same signatures.
-- 'tweakAddXOnlyPubKey' and 'tweakAddXOnlySecKey' apply a BIP-341 Taproot
-- tweak. Computing the tweak itself, a tagged hash of the internal key and
-- the script tree, is left to the caller.
--
-- 'signSchnorr' is deterministic. BIP-340 recommends fresh auxiliary
-- randomness for every signature, which 'signSchnorrIO' provides. Every
-- Schnorr signing function verifies the signature before returning it, as
-- BIP-340 requires.
--
-- == Contexts
--
-- libsecp256k1 needs a context object for every call. It holds the error
-- callback and the random blinding values that protect secret key operations
-- against side channels. No function here takes one: the package keeps a
-- single global context.
--
-- * __Created on first use__, once per process, even when several threads
--   arrive together. That call is slower than later ones: it creates the
--   context and reads 32 bytes from the operating system's secure random
--   source. If that fails, the call raises an error.
--
-- * __Randomized once__, with those bytes, before anything uses it. Blinding
--   changes how the computation runs, not its results.
--
-- * __Never changed again.__ The context is only read, so any number of
--   threads can use it without a lock, and signing can stay pure.
--   Randomizing it again while another thread signs would be a data race in
--   the C library, so there is no function for it, and the context is in a
--   hidden module.
--
-- * __Never destroyed.__
--
-- The trade-off: no context per thread, and no re-randomizing during a long
-- run.
--
-- == Differences from Bitcoin Core
--
-- 'signMsg' is plain RFC 6979 and matches the published test vectors.
-- Bitcoin Core also grinds the nonce until r is below 2^255, which keeps DER
-- signatures at 70 bytes or fewer. 'signMsgLowR' does the same and gives the same
-- signatures as Bitcoin Core.
--
-- 'verifySig' only accepts lower-S signatures, as libsecp256k1 does. Bitcoin
-- Core normalizes a signature before verifying it, because high-S signatures
-- exist in old blocks. Use 'normalizeSig' before 'verifySig' for that.
--
-- Bitcoin Core verifies every ECDSA signature it makes, as a precaution
-- against a corrupted signature. 'signMsg' does not. The Schnorr signing
-- functions do, because BIP-340 requires it.
--
-- Bitcoin Core's Schnorr signing applies the Taproot tweak itself when it is
-- given a Merkle root. Here 'tweakAddXOnlySecKey' does that step separately.
--
-- == Public key recovery
--
-- ECDSA public key recovery, which Bitcoin signed messages use, is in the
-- module @Crypto.Secp256k1.Recovery@. It is built when the @recovery@ flag of
-- the package is on, which is the default.
module Crypto.Secp256k1
  ( -- * Messages
    Msg,
    msg,

    -- * Secret Keys
    SecKey,
    secKey,
    derivePubKey,

    -- * Public Keys
    PubKey,
    pubKey,
    importPubKey,
    exportPubKey,

    -- * Signatures
    Sig,
    sig,
    signMsg,
    signMsgLowR,
    verifySig,
    normalizeSig,
    isLowS,
    isLowR,

    -- ** DER
    importSig,
    exportSig,

    -- ** Compact
    CompactSig,
    compactSig,
    exportCompactSig,
    importCompactSig,

    -- * Addition & Multiplication
    Tweak,
    tweak,
    tweakAddSecKey,
    tweakMulSecKey,
    tweakAddPubKey,
    tweakMulPubKey,
    combinePubKeys,
    tweakNegate,

    -- * Schnorr Signatures (BIP-340)
    SchnorrSig,
    schnorrSig,
    signSchnorr,
    signSchnorrWithAux,
    signSchnorrIO,
    verifySchnorr,

    -- ** X-Only Public Keys
    importXOnlyPubKey,
    exportXOnlyPubKey,

    -- ** Taproot Tweaks (BIP-341)
    tweakAddXOnlyPubKey,
    tweakAddXOnlySecKey,
  )
where

import Crypto.Secp256k1.Internal.Base
