-- | What every spec of the suite runs under: hspec-discover wraps the whole
-- suite in 'hook'.
--
-- A property runs 10 cases, not the 100 of QuickCheck. Random cases reach
-- the edges of the input (the keys 1 and n - 1, a zero tweak, an odd y) by
-- chance only: the specs state those as examples, next to the vectors of
-- RFC 6979, Bitcoin Core and the BIPs, and a property runs a few random
-- cases beside them. A property that needs more says so with a comment, and
-- @--qc-max-success@ on the command line still sets the count of a run.
module SpecHook (hook) where

import Control.Applicative ((<|>))
import Test.Hspec (Spec)
import Test.Hspec.Core.Runner (Config (..))
import Test.Hspec.Core.Spec (modifyConfig)

hook :: Spec -> Spec
hook spec = do
  modifyConfig $ \c -> c {configQuickCheckMaxSuccess = configQuickCheckMaxSuccess c <|> Just 10}
  spec
