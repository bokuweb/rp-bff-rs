import Lean
import RpBff.Bytes
import RpBff.ReturnTo
import RpBff.CookiePair
import RpBff.SessionChunks
import RpBff.LoginRedemption

/-!
# Audit: what each theorem depends on

`#audit t₁ t₂ ...` fails the build if a theorem depends on anything beyond the three axioms
Lean itself uses (`propext`, `Classical.choice`, `Quot.sound`). A `sorry` (`sorryAx`), a
`native_decide` (`Lean.ofReduceBool`) or an `axiom` of ours would be caught here.
-/

open Lean Elab Command in
elab "#audit " ids:ident* : command => do
  let allowed : List Name := [``propext, ``Classical.choice, ``Quot.sound]
  for id in ids do
    let name ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
    let axioms ← liftCoreM <| collectAxioms name
    let bad := axioms.filter fun a => !allowed.contains a
    unless bad.isEmpty do
      throwError "{name} depends on {bad}"

-- Bytes
#audit RpBff.splitOnce_spec RpBff.sep_not_mem_splitOn

-- M1: ReturnTo::parse
#audit RpBff.ReturnTo.parse_head RpBff.ReturnTo.parse_second RpBff.ReturnTo.parse_printable
  RpBff.ReturnTo.parse_length RpBff.ReturnTo.parse_idempotent RpBff.ReturnTo.parse_result

-- M2: the Cookie header reader
#audit RpBff.CookiePair.cookiePair_name_token RpBff.CookiePair.cookiePair_name_framed
  RpBff.CookiePair.cookiePair_name_no_eq RpBff.CookiePair.cookiePair_host
  RpBff.CookiePair.cookiePairs_sound RpBff.CookiePair.cookiePairs_host

-- M3: session chunks
#audit RpBff.Session.chunkIndex_canonical RpBff.Session.chunkIndex_unique
  RpBff.Session.chunkName_injective RpBff.Session.join_set
  RpBff.Session.join_ignores_other_cookies RpBff.Session.setSession_refuses_iff
  RpBff.Session.setSession_chunks_bounded RpBff.Session.setSession_removes_only_stale
  RpBff.Session.setSession_clears_stale
  RpBff.Session.clear_then_no_session RpBff.Session.clear_removes_only_sent_chunks

-- M4: login redemption
#audit RpBff.Login.at_most_one_session RpBff.Login.redeemed_only_by_the_starter
  RpBff.Login.no_step_redeems_for_a_stranger RpBff.Login.non_atomic_redeems_twice
  RpBff.Login.callback_needs_the_secret RpBff.Login.url_tokens_key_no_login
