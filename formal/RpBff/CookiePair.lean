import RpBff.Bytes

/-!
# M2: reading the `Cookie` header (src/axum.rs: `cookie_pairs`, `cookie_pair`, `strip_wsp`)

The session cookie is called `__Host-bff-session`. A browser applies the `__Host-` rules
(Secure, no Domain, Path=/, so no sibling subdomain can set it) only to a name that starts
with those bytes. Any other spelling that this reader took for the session cookie would be
a cookie a sibling subdomain, or a plain-http response, can plant. The promise: the reader
returns the name exactly as the browser stored it, and the only bytes it drops from around
a name are SP and HTAB.

`cookiePair` reads one `;`-free piece of the header, `cookiePairs` the whole header.
-/

namespace RpBff.CookiePair

/-- `SESSION_COOKIE` (src/cookie.rs). -/
def hostSession : Bytes := ascii "__Host-bff-session"

/-- RFC 2616 §2.2 separators, which a cookie name (a token) cannot hold: `SEPARATORS`. -/
def separators : Bytes := ascii "()<>@,;:\\\"/[]?={} \t"

/-- The closure in `strip_wsp`: SP and HTAB only. -/
def isWsp (b : UInt8) : Bool := b == 0x20 || b == 0x09

/-- `strip_wsp`: drop SP and HTAB from both ends, nothing else. -/
def stripWsp (b : Bytes) : Bytes :=
  ((b.dropWhile isWsp).reverse.dropWhile isWsp).reverse

/-- `b.is_ascii_graphic() && !SEPARATORS.contains(&b)`. -/
def isTokenByte (b : UInt8) : Bool :=
  (0x21 ≤ b && b ≤ 0x7E) && !separators.contains b

/-- `String::from_utf8(..).is_ok()`: the well-formed byte sequences of Unicode
Table 3-7 (no overlong forms, no surrogates, nothing above U+10FFFF). -/
def validUtf8 : Bytes → Bool
  | [] => true
  | b :: rest =>
    if b < 0x80 then validUtf8 rest
    else if 0xC2 ≤ b && b ≤ 0xDF then
      match rest with
      | c :: r => (0x80 ≤ c && c ≤ 0xBF) && validUtf8 r
      | _ => false
    else if 0xE0 ≤ b && b ≤ 0xEF then
      match rest with
      | c :: d :: r =>
        (if b == 0xE0 then 0xA0 ≤ c && c ≤ 0xBF
         else if b == 0xED then 0x80 ≤ c && c ≤ 0x9F
         else 0x80 ≤ c && c ≤ 0xBF) &&
        (0x80 ≤ d && d ≤ 0xBF) && validUtf8 r
      | _ => false
    else if 0xF0 ≤ b && b ≤ 0xF4 then
      match rest with
      | c :: d :: e :: r =>
        (if b == 0xF0 then 0x90 ≤ c && c ≤ 0xBF
         else if b == 0xF4 then 0x80 ≤ c && c ≤ 0x8F
         else 0x80 ≤ c && c ≤ 0xBF) &&
        (0x80 ≤ d && d ≤ 0xBF) && (0x80 ≤ e && e ≤ 0xBF) && validUtf8 r
      | _ => false
    else false

/-- `cookie_pair`: one piece of the header, `name=value`. `None` when there is no `=`,
the name is not a token, or the name or value is not UTF-8. -/
def cookiePair (pair : Bytes) : Option (Bytes × Bytes) :=
  match splitOnce 0x3D pair with
  | none => none
  | some (rawName, rawValue) =>
    let name := stripWsp rawName
    let value := stripWsp rawValue
    if !name.isEmpty && name.all isTokenByte then
      if validUtf8 name && validUtf8 value then some (name, value) else none
    else none

/-- `cookie_pairs`: every piece of a `Cookie` header value that reads, in order. A piece
that does not is skipped alone. -/
def cookiePairs (header : Bytes) : List (Bytes × Bytes) :=
  (splitOn 0x3B header).filterMap cookiePair

theorem isWsp_iff {c : UInt8} : isWsp c = true ↔ c = 0x20 ∨ c = 0x09 := by
  simp [isWsp]

/-! ## Facts about `stripWsp` -/

theorem dropWhile_frame (p : UInt8 → Bool) (l : Bytes) :
    ∃ pre, (∀ b ∈ pre, p b = true) ∧ l = pre ++ l.dropWhile p := by
  refine ⟨l.takeWhile p, fun b hb => List.all_eq_true.mp List.all_takeWhile b hb, ?_⟩
  exact (List.takeWhile_append_dropWhile).symm

/-- What `stripWsp` leaves is the input with SP and HTAB taken off both ends. -/
theorem stripWsp_frame (b : Bytes) :
    ∃ pre post, (∀ c ∈ pre, c = 0x20 ∨ c = 0x09) ∧ (∀ c ∈ post, c = 0x20 ∨ c = 0x09) ∧
      b = pre ++ stripWsp b ++ post := by
  obtain ⟨pre, hpre, h1⟩ := dropWhile_frame isWsp b
  obtain ⟨post', hpost', h2⟩ := dropWhile_frame isWsp (b.dropWhile isWsp).reverse
  refine ⟨pre, post'.reverse, fun c hc => isWsp_iff.mp (hpre c hc),
    fun c hc => isWsp_iff.mp (hpost' c (by simpa using hc)), ?_⟩
  have : (b.dropWhile isWsp) = (stripWsp b) ++ post'.reverse := by
    have h3 := congrArg List.reverse h2
    simp only [List.reverse_append, List.reverse_reverse] at h3
    simp only [stripWsp]
    exact h3
  rw [List.append_assoc, ← this]
  exact h1

/-! ## M2 theorems -/

/-- An accepted name is a nonempty token: ASCII graphic, no separator. -/
theorem cookiePair_name_token {p n v : Bytes} (h : cookiePair p = some (n, v)) :
    n ≠ [] ∧ ∀ b ∈ n, isTokenByte b = true := by
  unfold cookiePair at h
  split at h
  · simp at h
  · rename_i rawName rawValue _
    simp only at h
    split at h
    · rename_i hn
      split at h
      · simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, _⟩ := h
        simp only [Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true] at hn
        refine ⟨?_, hn.2⟩
        intro hnil
        simp [hnil] at hn
      · simp at h
    · simp at h

/-- The bytes before the first `=` are SP and HTAB, the name, SP and HTAB. Nothing is
decoded and nothing else is trimmed. -/
theorem cookiePair_name_framed {p n v : Bytes} (h : cookiePair p = some (n, v)) :
    ∃ pre post rest,
      (∀ c ∈ pre, c = 0x20 ∨ c = 0x09) ∧ (∀ c ∈ post, c = 0x20 ∨ c = 0x09) ∧
      p = pre ++ n ++ post ++ 0x3D :: rest := by
  unfold cookiePair at h
  split at h
  · simp at h
  · rename_i rawName rawValue hsplit
    simp only at h
    obtain ⟨_, hp⟩ := splitOnce_spec hsplit
    obtain ⟨pre, post, hpre, hpost, hraw⟩ := stripWsp_frame rawName
    split at h
    · split at h
      · simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, _⟩ := h
        refine ⟨pre, post, rawValue, hpre, hpost, ?_⟩
        rw [hp]
        exact congrArg (· ++ 0x3D :: rawValue) hraw
      · simp at h
    · simp at h

/-- The name has no `=` in it, so it is exactly what lies before the first `=`. -/
theorem cookiePair_name_no_eq {p n v : Bytes} (h : cookiePair p = some (n, v)) : 0x3D ∉ n := by
  obtain ⟨_, htok⟩ := cookiePair_name_token h
  intro hmem
  have := htok 0x3D hmem
  revert this
  decide

/-- The session cookie is read only when its name is `__Host-bff-session` spelled
exactly, with at most SP and HTAB around it: there is no way to a cookie that
a browser would not treat as the `__Host-` one. -/
theorem cookiePair_host {p v : Bytes} (h : cookiePair p = some (hostSession, v)) :
    ∃ pre post rest,
      (∀ c ∈ pre, c = 0x20 ∨ c = 0x09) ∧ (∀ c ∈ post, c = 0x20 ∨ c = 0x09) ∧
      p = pre ++ hostSession ++ post ++ 0x3D :: rest :=
  cookiePair_name_framed h

/-- The same for a whole header: every pair it yields comes from one `;`-free piece. -/
theorem cookiePairs_sound {h n v : Bytes} (hmem : (n, v) ∈ cookiePairs h) :
    ∃ piece, piece ∈ splitOn 0x3B h ∧ 0x3B ∉ piece ∧ cookiePair piece = some (n, v) := by
  unfold cookiePairs at hmem
  obtain ⟨piece, hpiece, hp⟩ := List.mem_filterMap.mp hmem
  exact ⟨piece, hpiece, sep_not_mem_splitOn 0x3B h piece hpiece, hp⟩

/-- A header yields a pair named `__Host-bff-session` only from a piece of the form
(SP|HTAB)* `__Host-bff-session` (SP|HTAB)* `=` ... . -/
theorem cookiePairs_host {h v : Bytes} (hmem : (hostSession, v) ∈ cookiePairs h) :
    ∃ piece pre post rest, piece ∈ splitOn 0x3B h ∧
      (∀ c ∈ pre, c = 0x20 ∨ c = 0x09) ∧ (∀ c ∈ post, c = 0x20 ∨ c = 0x09) ∧
      piece = pre ++ hostSession ++ post ++ 0x3D :: rest := by
  obtain ⟨piece, hpiece, _, hp⟩ := cookiePairs_sound hmem
  obtain ⟨pre, post, rest, h1, h2, h3⟩ := cookiePair_host hp
  exact ⟨piece, pre, post, rest, hpiece, h1, h2, h3⟩

end RpBff.CookiePair
