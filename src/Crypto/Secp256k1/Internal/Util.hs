{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE FlexibleInstances #-}

-- | Helpers to move bytes between Haskell and the C library safely.
--
-- Most mistakes in C bindings are about memory: passing a buffer of the wrong
-- size, letting the C side write into a 'ByteString' that other code shares,
-- or leaking a buffer when an exception is thrown. Every binding goes through
-- these functions, which check lengths before calling C, give the C library
-- fresh buffers to write into, and free them on every path. This module is
-- internal and has no API stability guarantee.
module Crypto.Secp256k1.Internal.Util where

import Control.Exception (onException)
import Crypto.Secp256k1.Internal.ForeignTypes (Seed32)
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.ByteString.Builder (byteStringHex, stringUtf8, toLazyByteString)
import qualified Data.ByteString.Lazy as BL
import qualified Data.ByteString.Lazy.Char8 as BLC
import qualified Data.ByteString.Unsafe as BU
import Foreign (Ptr, castPtr, copyBytes, free, mallocBytes)
import Foreign.C (CSize (..))
import System.Entropy (getEntropy)

-- | The text that 'decodeHex' reads: a 'ByteString', or a 'String' as its
-- UTF-8 bytes.
class HexText a where
  hexTextBytes :: a -> ByteString

instance HexText ByteString where
  hexTextBytes = id

instance HexText [Char] where
  hexTextBytes = BL.toStrict . toLazyByteString . stringUtf8

-- | Decode hex, in lowercase, uppercase or both mixed, or 'Nothing' if the
-- string has an odd number of digits or any character that is not one of
-- @0-9@, @a-f@ and @A-F@. The empty string is no bytes. A 'String' is read as
-- its UTF-8 bytes, so a character that is not ASCII is refused.
--
-- This reads the hex of 'Read' and 'Data.String.IsString', a few dozen
-- digits at a time, so it is short rather than fast: a list of bytes and a
-- test of each digit. haskoin-core, which depends on this package, has a
-- fast decoder of its own for hex in bulk.
decodeHex :: (HexText a) => a -> Maybe ByteString
decodeHex str = BS.pack <$> pairs (BS.unpack (hexTextBytes str))
  where
    pairs (high : low : rest) = do
      h <- hexDigit high
      l <- hexDigit low
      (h `shiftL` 4 .|. l :) <$> pairs rest
    pairs [_] = Nothing
    pairs [] = Just []
    hexDigit w
      | w >= 0x30 && w <= 0x39 = Just (w - 0x30) -- 0-9
      | w >= 0x61 && w <= 0x66 = Just (w - 0x61 + 10) -- a-f
      | w >= 0x41 && w <= 0x46 = Just (w - 0x41 + 10) -- A-F
      | otherwise = Nothing

-- | Show bytes as a quoted string of lowercase hex, which 'decodeHex' reads
-- back. The digits are those of the builder of bytestring.
showsHex :: ByteString -> ShowS
showsHex = shows . BLC.unpack . toLazyByteString . byteStringHex

-- | Pass the bytes of a 'ByteString' to C without copying them. Only for
-- arguments that the C library reads and never writes: writing would change a
-- 'ByteString' that may be shared.
unsafeUseByteString :: ByteString -> ((Ptr a, CSize) -> IO b) -> IO b
unsafeUseByteString bs f =
  BU.unsafeUseAsCStringLen bs $ \(b, l) ->
    f (castPtr b, fromIntegral l)

-- | Pass a copy of the bytes of a 'ByteString' to C.
useByteString :: ByteString -> ((Ptr a, CSize) -> IO b) -> IO b
useByteString bs f =
  BS.useAsCStringLen bs $ \(b, l) ->
    f (castPtr b, fromIntegral l)

-- | Like 'unsafeUseByteString', for an argument that the C library reads as a
-- fixed number of bytes. A 'ByteString' of any other length would make the
-- library read outside the buffer, so this raises an error instead. The name
-- is the Haskell type, for the error message.
useFixedByteString ::
  String -> Int -> ByteString -> ((Ptr a, CSize) -> IO b) -> IO b
useFixedByteString name len bs f
  | BS.length bs == len = unsafeUseByteString bs f
  | otherwise = wrongLength name len bs

-- | Raise the error for a value of the wrong length. The name is the Haskell
-- type, for the error message.
wrongLength :: String -> Int -> ByteString -> a
wrongLength name len bs =
  error $
    name
      ++ " must be "
      ++ show len
      ++ " bytes long, got "
      ++ show (BS.length bs)

-- | Allocate a buffer of the given size for the C library to fill. The buffer
-- becomes the result when the action reports success. It is freed when the
-- action reports failure or throws.
withOutput :: Int -> (Ptr a -> IO Bool) -> IO (Maybe ByteString)
withOutput len f = do
  ptr <- mallocBytes len
  ok <- f ptr `onException` free ptr
  if ok
    then Just <$> unsafePackByteString (ptr, fromIntegral len)
    else free ptr >> return Nothing

-- | Like 'withOutput', for a C function that always fills the buffer.
fillOutput :: Int -> (Ptr a -> IO ()) -> IO ByteString
fillOutput len f = do
  ptr <- mallocBytes len
  f ptr `onException` free ptr
  unsafePackByteString (ptr, fromIntegral len)

-- | Like 'withOutput', with the buffer starting as a copy of a fixed-size
-- input that the C library modifies in place. The input is left untouched.
withCopy ::
  String -> Int -> ByteString -> (Ptr a -> IO Bool) -> IO (Maybe ByteString)
withCopy name len bs f =
  useFixedByteString name len bs $ \(src, _) ->
    withOutput len $ \dst -> do
      copyBytes dst (castPtr src) len
      f dst

-- | Take ownership of a @malloc@'ed buffer as a 'ByteString', without copying.
unsafePackByteString :: (Ptr a, CSize) -> IO ByteString
unsafePackByteString (b, l) =
  BU.unsafePackMallocCStringLen (castPtr b, fromIntegral l)

-- | Copy a C buffer into a new 'ByteString'.
packByteString :: (Ptr a, CSize) -> IO ByteString
packByteString (b, l) =
  BS.packCStringLen (castPtr b, fromIntegral l)

-- | Pass 32 bytes from the operating system's secure random source to C.
withRandomSeed :: (Ptr Seed32 -> IO a) -> IO a
withRandomSeed go = do
  bs <- getEntropy 32
  useByteString bs $ go . fst
