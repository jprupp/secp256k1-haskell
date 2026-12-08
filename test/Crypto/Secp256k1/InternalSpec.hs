{-# LANGUAGE OverloadedStrings #-}

module Crypto.Secp256k1.InternalSpec (spec) where

import Control.Exception
import Control.Monad
import Control.Monad.Trans
import Crypto.Secp256k1.Internal.BaseOps
import Crypto.Secp256k1.Internal.ContextOps
import Crypto.Secp256k1.Internal.ForeignTypes
import Crypto.Secp256k1.Internal.Util
import Data.ByteString (ByteString)
import Data.Maybe (fromMaybe)
import Foreign
import System.Entropy
import Test.HUnit (Assertion, assertBool)
import Test.Hspec

spec :: Spec
spec = do
  -- The hex of Show, Read and IsString. These edges were checked against
  -- base16 2.0, which the package used until 3.1.2.
  describe "hex" $ do
    it "decodes nothing to nothing, each case of digit, and both mixed" $ do
      decodeHex ("" :: String) `shouldBe` Just ""
      decodeHex ("0123456789abcdef" :: String) `shouldBe` Just "\x01\x23\x45\x67\x89\xab\xcd\xef"
      decodeHex ("0123456789ABCDEF" :: String) `shouldBe` Just "\x01\x23\x45\x67\x89\xab\xcd\xef"
      decodeHex ("aBcD" :: String) `shouldBe` Just "\xab\xcd"
      decodeHex ("00ff" :: ByteString) `shouldBe` Just "\x00\xff"
    it "refuses an odd number of digits" $ do
      decodeHex ("0" :: String) `shouldBe` Nothing
      decodeHex ("abc" :: String) `shouldBe` Nothing
    it "refuses each character next to the ranges of digits, in either half of a byte" $
      forM_ ("/:@G`g \0" :: String) $ \c -> do
        decodeHex [c, '0'] `shouldBe` Nothing
        decodeHex ['0', c] `shouldBe` Nothing
        decodeHex ("00" ++ [c, '0']) `shouldBe` Nothing
    it "refuses characters that are not ASCII" $ do
      -- U+00E9 is two bytes in UTF-8, and U+00AB the character of a byte of hex
      decodeHex ("\xe9\&0" :: String) `shouldBe` Nothing
      decodeHex ("\xe9\xe9" :: String) `shouldBe` Nothing
      decodeHex ("\xab" :: String) `shouldBe` Nothing
      decodeHex ("\xff10\xff41" :: String) `shouldBe` Nothing
    it "shows bytes as quoted lowercase hex" $ do
      showsHex "" "" `shouldBe` "\"\""
      showsHex "\x01\x23\x45\x67\x89\xab\xcd\xef" "" `shouldBe` "\"0123456789abcdef\""
      showsHex "\x00\xff" " rest" `shouldBe` "\"00ff\" rest"
  -- The bindings that the public modules do not call. The others run under
  -- every test of Crypto.Secp256k1Spec, with the same vectors as were here.
  it "clones a context" cloneContextTest
  it "verifies a secret key" ecSecKeyVerifyTest

withEntropy :: (Ptr Seed32 -> IO a) -> IO a
withEntropy f =
  getEntropy 32 >>= \e ->
    useByteString e $ \(s, _) -> f s

cloneContextTest :: Assertion
cloneContextTest = do
  (x1, x2) <- liftIO $ do
    x1 <- contextCreate signVerify
    ret <- withEntropy $ contextRandomize x1
    unless (isSuccess ret) $ error "failed to randomize context"
    x2 <- contextClone x1
    return (x1, x2)
  assertBool "original context not null" $ x1 /= nullPtr
  assertBool "cloned context not null" $ x2 /= nullPtr
  assertBool "context ptrs different" $ x1 /= x2

signCtx :: IO (Ptr LCtx)
signCtx =
  contextCreate sign >>= \c ->
    withEntropy (contextRandomize c) >>= \r ->
      unless (isSuccess r) (error "failed to randomize context") >> return c

withSignCtxPtr :: (Ptr LCtx -> IO a) -> IO a
withSignCtxPtr = bracket signCtx contextDestroy

-- | A key in the range, and the keys 0 and n just outside it.
ecSecKeyVerifyTest :: Assertion
ecSecKeyVerifyTest = withSignCtxPtr $ \ctx -> do
  let verifies key = isSuccess <$> useByteString key (\(k, _) -> ecSecKeyVerify ctx k)
  valid <- verifies (hex "f65255094d7773ed8dd417badc9fc045c1f80fdc5b2d25172b031ce6933e039a")
  assertBool "valid secret key" valid
  zeroKey <- verifies (hex "0000000000000000000000000000000000000000000000000000000000000000")
  assertBool "zero refused" (not zeroKey)
  orderKey <- verifies (hex "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
  assertBool "n refused" (not orderKey)

hex :: ByteString -> ByteString
hex = fromMaybe (error "InternalSpec: bad hex") . decodeHex
