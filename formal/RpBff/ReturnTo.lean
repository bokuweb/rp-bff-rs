import RpBff.Bytes

/-!
# M1: `ReturnTo::parse` (src/session.rs)

Where a login sends the browser back to. The promise: whatever a request puts in
`return_to`, the `Location` header the callback builds from it is a path on this site,
never another host, and never anything that can break out of a header line.

The model reads the input as UTF-8 bytes. The Rust function takes a `&str`, so the input
is always valid UTF-8, and `char::is_control` is then, byte for byte, "a byte below 0x20,
0x7F, or the two-byte encoding `C2 80`..`C2 9F` of a C1 control".
-/

namespace RpBff.ReturnTo

/-- `ReturnTo::MAX_LEN`. -/
def maxLen : Nat := 512

/-- `ReturnTo::root()`: the path `/`. -/
def root : Bytes := [0x2F]

/-- `char::is_control` on the character that starts here, read from UTF-8 bytes. -/
def controlAt : Bytes → Bool
  | [] => false
  | b :: rest =>
    b < 0x20 || b == 0x7F ||
      (b == 0xC2 &&
        match rest with
        | c :: _ => 0x80 ≤ c && c ≤ 0x9F
        | [] => false)

/-- `s.chars().any(char::is_control)`. -/
def hasControl : Bytes → Bool
  | [] => false
  | l@(_ :: rest) => controlAt l || hasControl rest

/-- `s.starts_with('/') && !s.starts_with("//") && !s.starts_with("/\\")`. -/
def startsLocal : Bytes → Bool
  | [] => false
  | b :: rest =>
    b == 0x2F &&
      match rest with
      | c :: _ => c != 0x2F && c != 0x5C
      | [] => true

/-- The `local` test of `ReturnTo::parse`. -/
def isLocal (s : Bytes) : Bool := startsLocal s && !hasControl s

/-- The uppercase hex digit of a nibble: `{b:02X}` is two of these. -/
def hexDigit (n : Nat) : UInt8 :=
  if n < 10 then (48 + n).toUInt8 else (55 + n).toUInt8

/-- A byte as `encoded.push(char::from(b))` or `encoded.push_str(&format!("%{b:02X}"))`. -/
def encodeByte (b : UInt8) : Bytes :=
  if b < 0x80 then [b] else [0x25, hexDigit (b.toNat / 16), hexDigit (b.toNat % 16)]

/-- The loop over `s.bytes()`. -/
def encode (s : Bytes) : Bytes := s.flatMap encodeByte

/-- `ReturnTo::parse`, as the bytes of the string it wraps. -/
def parse (s : Bytes) : Bytes :=
  if isLocal s then
    if (encode s).length ≤ maxLen then encode s else root
  else root

/-! ## Facts about the pieces -/

/-- Starts with `/`, and the next byte, if any, is neither `/` nor `\`. -/
def SafeStart (r : Bytes) : Prop :=
  ∃ rest, r = 0x2F :: rest ∧ ∀ c t, rest = c :: t → c ≠ 0x2F ∧ c ≠ 0x5C

theorem startsLocal_iff {s : Bytes} : startsLocal s = true ↔ SafeStart s := by
  constructor
  · intro h
    cases s with
    | nil => simp [startsLocal] at h
    | cons b rest =>
      cases rest with
      | nil =>
        simp only [startsLocal, Bool.and_eq_true, beq_iff_eq] at h
        exact ⟨[], by simp [h.1], by simp⟩
      | cons c t =>
        simp only [startsLocal, Bool.and_eq_true, beq_iff_eq, bne_iff_ne, ne_eq] at h
        obtain ⟨rfl, h1, h2⟩ := h
        exact ⟨c :: t, rfl, fun c' t' h' => by
          simp only [List.cons.injEq] at h'
          obtain ⟨rfl, rfl⟩ := h'
          exact ⟨h1, h2⟩⟩
  · rintro ⟨rest, rfl, h⟩
    cases rest with
    | nil => simp [startsLocal]
    | cons c t =>
      obtain ⟨h1, h2⟩ := h c t rfl
      simp [startsLocal, h1, h2]

theorem hasControl_cons {b : UInt8} {rest : Bytes} (h : hasControl (b :: rest) = false) :
    ¬ b < 0x20 ∧ b ≠ 0x7F ∧ hasControl rest = false := by
  simp only [hasControl, controlAt, Bool.or_eq_false_iff] at h
  obtain ⟨⟨⟨h1, h2⟩, _⟩, h4⟩ := h
  exact ⟨by simpa using h1, by simpa using h2, h4⟩

theorem noControl_bounds {s : Bytes} (h : hasControl s = false) :
    ∀ b ∈ s, ¬ b < 0x20 ∧ b ≠ 0x7F := by
  induction s with
  | nil => simp
  | cons c cs ih =>
    obtain ⟨h1, h2, h3⟩ := hasControl_cons h
    intro b hb
    rcases List.mem_cons.mp hb with rfl | hb
    · exact ⟨h1, h2⟩
    · exact ih h3 b hb

theorem hexDigit_printable (n : Nat) (h : n < 16) : 0x20 ≤ hexDigit n ∧ hexDigit n ≤ 0x7E := by
  unfold hexDigit
  split <;> (constructor <;>
    (simp only [Nat.toUInt8, UInt8.le_iff_toNat_le, UInt8.toNat_ofNat, UInt8.toNat_ofNat']; omega))

theorem encodeByte_printable {b : UInt8} (h1 : ¬ b < 0x20) (h2 : b ≠ 0x7F) :
    ∀ c ∈ encodeByte b, 0x20 ≤ c ∧ c ≤ 0x7E := by
  intro c hc
  unfold encodeByte at hc
  by_cases hb : b < 0x80
  · simp only [hb, ↓reduceIte, List.mem_singleton] at hc
    subst hc
    constructor <;> byte_omega
  · simp only [hb, ↓reduceIte, List.mem_cons, List.not_mem_nil, or_false] at hc
    have := b.toNat_lt
    rcases hc with rfl | rfl | rfl
    · constructor <;> byte_omega
    · exact hexDigit_printable _ (by omega)
    · exact hexDigit_printable _ (by omega)

theorem encode_printable {s : Bytes} (h : hasControl s = false) :
    ∀ c ∈ encode s, 0x20 ≤ c ∧ c ≤ 0x7E := by
  intro c hc
  simp only [encode, List.mem_flatMap] at hc
  obtain ⟨b, hb, hc⟩ := hc
  obtain ⟨h1, h2⟩ := noControl_bounds h b hb
  exact encodeByte_printable h1 h2 c hc

theorem encode_of_ascii {s : Bytes} (h : ∀ b ∈ s, b < 0x80) : encode s = s := by
  induction s with
  | nil => simp [encode]
  | cons b bs ih =>
    have hb : b < 0x80 := h b (by simp)
    have := ih (fun c hc => h c (by simp [hc]))
    simp only [encode, List.flatMap_cons, encodeByte, hb, ↓reduceIte] at this ⊢
    simp [this]

theorem hasControl_of_printable {s : Bytes} (h : ∀ c ∈ s, 0x20 ≤ c ∧ c ≤ 0x7E) :
    hasControl s = false := by
  induction s with
  | nil => simp [hasControl]
  | cons b bs ih =>
    have ⟨h1, h2⟩ := h b (by simp)
    have hrest := ih (fun c hc => h c (by simp [hc]))
    have hb1 : ¬ b < 0x20 := by byte_omega
    have hb2 : ¬ b == 0x7F := by simp; byte_omega
    have hb3 : ¬ b == 0xC2 := by simp; byte_omega
    simp [hasControl, controlAt, hrest, hb1, hb2, hb3]

theorem encode_cons_slash (t : Bytes) : encode (0x2F :: t) = 0x2F :: encode t := by
  simp [encode, encodeByte]

theorem encode_safeStart {s : Bytes} (h : SafeStart s) : SafeStart (encode s) := by
  obtain ⟨rest, rfl, h⟩ := h
  refine ⟨encode rest, encode_cons_slash rest, ?_⟩
  intro c t hct
  cases rest with
  | nil => simp [encode] at hct
  | cons d ds =>
    obtain ⟨hd1, hd2⟩ := h d ds rfl
    simp only [encode, List.flatMap_cons, encodeByte] at hct
    by_cases hb : d < 0x80
    · simp only [hb, ↓reduceIte, List.singleton_append, List.cons.injEq] at hct
      obtain ⟨rfl, _⟩ := hct
      exact ⟨hd1, hd2⟩
    · simp only [hb, ↓reduceIte, List.cons_append, List.cons.injEq] at hct
      obtain ⟨rfl, _⟩ := hct
      constructor <;> byte_omega

/-! ## M1 theorems -/

theorem isLocal_iff {s : Bytes} : isLocal s = true ↔ SafeStart s ∧ hasControl s = false := by
  simp [isLocal, startsLocal_iff]

/-- The shape every output has. -/
structure Result (r : Bytes) : Prop where
  safeStart : SafeStart r
  printable : ∀ c ∈ r, 0x20 ≤ c ∧ c ≤ 0x7E
  short : r.length ≤ maxLen

theorem root_result : Result root := by
  refine ⟨⟨[], rfl, by simp⟩, ?_, by simp [root, maxLen]⟩
  intro c hc
  simp only [root, List.mem_singleton] at hc
  subst hc
  constructor <;> byte_omega

/-- The output of `parse` has the shape of `Result`, whatever the input. -/
theorem parse_result (s : Bytes) : Result (parse s) := by
  unfold parse
  split
  · rename_i hl
    obtain ⟨hs, hc⟩ := isLocal_iff.mp hl
    split
    · rename_i hlen
      exact ⟨encode_safeStart hs, encode_printable hc, hlen⟩
    · exact root_result
  · exact root_result

/-- The output starts with `/`. -/
theorem parse_head (s : Bytes) : ∃ rest, parse s = 0x2F :: rest := by
  obtain ⟨rest, h, _⟩ := (parse_result s).safeStart
  exact ⟨rest, h⟩

/-- The second byte is neither `/` nor `\`, so the output is never read as `//host` or
`/\host`. -/
theorem parse_second (s : Bytes) (c : UInt8) (t : Bytes)
    (h : parse s = 0x2F :: c :: t) : c ≠ 0x2F ∧ c ≠ 0x5C := by
  obtain ⟨rest, h1, h2⟩ := (parse_result s).safeStart
  rw [h] at h1
  simp only [List.cons.injEq, true_and] at h1
  exact h2 c t h1.symm

/-- Every output byte is printable ASCII: no control character, no byte a header line
cannot carry. -/
theorem parse_printable (s : Bytes) : ∀ c ∈ parse s, 0x20 ≤ c ∧ c ≤ 0x7E :=
  (parse_result s).printable

/-- The output fits the 512 bytes a sealed login cookie has room for. -/
theorem parse_length (s : Bytes) : (parse s).length ≤ 512 :=
  (parse_result s).short

/-- A string of the output's shape is its own parse. -/
theorem parse_of_result {r : Bytes} (h : Result r) : parse r = r := by
  have hlocal : isLocal r = true :=
    isLocal_iff.mpr ⟨h.safeStart, hasControl_of_printable h.printable⟩
  have hascii : ∀ b ∈ r, b < 0x80 := by
    intro b hb
    have := (h.printable b hb).2
    byte_omega
  have henc := encode_of_ascii hascii
  have hlen : ¬ maxLen < r.length := by have := h.short; omega
  simp [parse, hlocal, henc, hlen]

/-- Parsing twice is parsing once. -/
theorem parse_idempotent (s : Bytes) : parse (parse s) = parse s :=
  parse_of_result (parse_result s)

end RpBff.ReturnTo
