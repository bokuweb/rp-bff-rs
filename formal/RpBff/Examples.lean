import RpBff.ReturnTo
import RpBff.CookiePair
import RpBff.SessionChunks

/-!
# Examples: the Rust unit tests, run on the models

Each `#guard` is a case from the unit tests in src/session.rs, src/axum.rs or src/cookie.rs,
evaluated on the model when the library builds. The model that is proved about is, here, at
least as strict as the tests the code already had.
-/

open RpBff

private def utf8 (s : String) : Bytes := s.toUTF8.toList

private def rt (s : String) : Bytes := ReturnTo.parse (utf8 s)

-- src/session.rs: return_to_accepts_only_local_paths
#guard ["/", "/x", "/a/b?c=d#e", "/%2F"].all fun s => rt s == utf8 s
#guard ["", "x", "//evil.example", "/\\evil.example", "https://evil.example",
  "javascript:alert(1)", "/a\r\nSet-Cookie: x=y"].all fun s => rt s == utf8 "/"

-- return_to_is_capped_at_512_bytes
#guard rt ("/" ++ "".pushn 'a' 511) == utf8 ("/" ++ "".pushn 'a' 511)
#guard rt ("/" ++ "".pushn 'a' 512) == utf8 "/"

-- return_to_percent_encodes_bytes_outside_ascii
#guard rt "/記事/1?q=あ" == utf8 "/%E8%A8%98%E4%BA%8B/1?q=%E3%81%82"
#guard rt "/ /x" == utf8 "/%C2%A0/x"
#guard rt "/\u0085x" == utf8 "/"
#guard ReturnTo.parse (rt "/あ") == rt "/あ"

-- the_512_byte_cap_applies_to_the_encoded_form
#guard rt ("/" ++ "".pushn 'あ' 57) == utf8 "/"
#guard (rt ("/" ++ "".pushn 'あ' 56 ++ "".pushn 'a' 7)).length == 512

private def pair (s : String) : Option (Bytes × Bytes) := CookiePair.cookiePair (utf8 s)

-- src/axum.rs: names_are_read_as_a_browser_stores_them
#guard pair " \t__Host-bff-session = id \t" == some (CookiePair.hostSession, utf8 "id")
#guard [" __Host-bff-session=id", "　__Host-bff-session=id", "__%48ost-bff-session=id",
  "\u000b__Host-bff-session=id"].all fun s => (pair s).map (·.1) != some CookiePair.hostSession
#guard pair "lang=日本語" == some (utf8 "lang", utf8 "日本語")
#guard pair "noequals" == none
#guard pair "=value" == none
-- a value that is not UTF-8 skips the pair, and only that pair
#guard CookiePair.cookiePairs ([0x61, 0x3D, 0xFF, 0x3B, 0x62, 0x3D, 0x63]) ==
  [(utf8 "b", utf8 "c")]

private def jar (cs : List (String × String)) : Session.Jar :=
  cs.map fun (n, v) => (utf8 n, utf8 v)

private def sess (i : Nat) : String := s!"__Host-bff-sess.{i}"

-- src/cookie.rs: a_gap_a_bad_count_or_a_non_canonical_name_is_not_a_session
#guard Session.joinSession (jar []) == none
#guard Session.joinSession (jar [(sess 0, "3.a"), (sess 2, "c")]) == none
#guard Session.joinSession (jar [(sess 1, "b")]) == none
#guard Session.joinSession (jar [("__Host-bff-sess.00", "1.a")]) == none
#guard ["a", "0.a", "5.a", "+1.a", "01.a", "x.a", ".a", "10.a"].all fun bad =>
  Session.joinSession (jar [(sess 0, bad)]) == none
#guard Session.joinSession (jar [(sess 0, "2.a"), (sess 1, "b")]) == some (utf8 "ab")

-- higher_chunks_past_the_count_are_ignored
#guard Session.joinSession
    (jar [(sess 0, "1.a"), (sess 1, "left over"), (sess 3, "left over")]) == some (utf8 "a")

-- chunks_are_at_most_3800_bytes_and_join_back
#guard
  let sealed := utf8 ("".pushn 'a' (3800 * 2 + 5))
  match Session.setSession sealed [] with
  | none => false
  | some cs =>
    let sets := cs.filterMap fun
      | .set n v => some (n, v)
      | .remove _ => none
    sets.map (·.1) == [Session.chunkName 0, Session.chunkName 1, Session.chunkName 2] &&
      sets.all (·.2.length ≤ 3800) &&
      Session.joinSession sets.reverse == some sealed

-- writing_removes_the_stale_higher_chunks_only
#guard
  match Session.setSession (utf8 "short") (jar [(sess 0, "a"), (sess 1, "b"), (sess 2, "c"),
      ("unrelated", "x")]) with
  | none => false
  | some cs =>
    cs.filterMap (fun | .remove n => some n | .set _ _ => none) ==
      [Session.chunkName 1, Session.chunkName 2]

-- a_session_that_needs_too_many_cookies_is_refused
#guard (Session.setSession (utf8 ("".pushn 'a' (3800 * 4 - 2))) []).map (·.length) == some 4
#guard (Session.setSession (utf8 ("".pushn 'a' (3800 * 4 - 1))) []).isNone

-- clearing_removes_the_chunks_the_browser_sent
#guard (Session.clearSession (jar [(sess 1, "b"), (sess 3, "d")])).length == 2
#guard (Session.clearSession []).length == 0
