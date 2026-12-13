{-# LANGUAGE OverloadedStrings #-}

module Crypto.Secp256k1.InternalSpec (spec) where

import Control.Monad (forM_)
import Crypto.Secp256k1.Internal.Util
import Data.ByteString (ByteString)
import Test.Hspec

spec :: Spec
spec = do
  -- The hex of Show, Read and IsString.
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
