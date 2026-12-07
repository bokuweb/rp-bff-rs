/-!
# Byte strings

The Rust functions modelled here read `&str`, `&[u8]` and `String`. Every model works on
the bytes, as a `List UInt8`, so that a theorem is about the same objects the code sees.
-/

namespace RpBff

abbrev Bytes := List UInt8

/-- Closes a goal that is linear arithmetic over the values of `UInt8` bytes and
literals: it moves every `UInt8` comparison to `Nat` and calls `omega`. -/
macro "byte_omega" : tactic =>
  `(tactic| (simp only [UInt8.lt_iff_toNat_lt, UInt8.le_iff_toNat_le, UInt8.toNat_ofNat,
      ne_eq, ← UInt8.toNat_inj] at *; omega))

/-- The bytes of an ASCII string literal. -/
def ascii (s : String) : Bytes := s.toList.map fun c => c.toNat.toUInt8

/-- `str::split_once(sep)` for a one-byte separator: the bytes before the first `sep`
and after it, or `none` when there is no `sep`. -/
def splitOnce (sep : UInt8) : Bytes → Option (Bytes × Bytes)
  | [] => none
  | b :: bs =>
    if b == sep then some ([], bs)
    else (splitOnce sep bs).map fun (before, after) => (b :: before, after)

/-- `<[u8]>::split(|&b| b == sep)`: always at least one item. -/
def splitOn (sep : UInt8) : Bytes → List Bytes
  | [] => [[]]
  | b :: bs =>
    if b == sep then [] :: splitOn sep bs
    else
      match splitOn sep bs with
      | seg :: segs => (b :: seg) :: segs
      | [] => [[b]]

theorem splitOnce_spec {sep : UInt8} {l before after : Bytes}
    (h : splitOnce sep l = some (before, after)) :
    sep ∉ before ∧ l = before ++ sep :: after := by
  induction l generalizing before after with
  | nil => simp [splitOnce] at h
  | cons b bs ih =>
    unfold splitOnce at h
    by_cases hb : b == sep
    · simp [hb] at h
      obtain ⟨rfl, rfl⟩ := h
      simp at hb
      simp [hb]
    · simp only [hb, Bool.false_eq_true, ↓reduceIte] at h
      cases h' : splitOnce sep bs with
      | none => simp [h'] at h
      | some p =>
        obtain ⟨b', a'⟩ := p
        simp [h'] at h
        obtain ⟨rfl, rfl⟩ := h
        obtain ⟨h1, h2⟩ := ih h'
        simp at hb
        refine ⟨?_, ?_⟩
        · simp [h1]; exact fun h => hb h.symm
        · simp [h2]

theorem splitOn_ne_nil (sep : UInt8) (l : Bytes) : splitOn sep l ≠ [] := by
  induction l with
  | nil => simp [splitOn]
  | cons b bs ih =>
    unfold splitOn
    split
    · simp
    · split <;> simp

/-- No item of a split holds the separator. -/
theorem sep_not_mem_splitOn (sep : UInt8) (l : Bytes) :
    ∀ seg ∈ splitOn sep l, sep ∉ seg := by
  induction l with
  | nil => simp [splitOn]
  | cons b bs ih =>
    intro seg hseg
    unfold splitOn at hseg
    by_cases hb : b == sep
    · simp only [hb, ↓reduceIte, List.mem_cons] at hseg
      rcases hseg with rfl | h
      · simp
      · exact ih seg h
    · simp only [hb, Bool.false_eq_true, ↓reduceIte] at hseg
      have hne : b ≠ sep := by simpa using hb
      cases h' : splitOn sep bs with
      | nil => simp [h'] at hseg; subst hseg; simp [hne.symm]
      | cons s ss =>
        simp only [h', List.mem_cons] at hseg
        rcases hseg with rfl | h
        · have := ih s (by simp [h'])
          simp [this, hne.symm]
        · exact ih seg (by simp [h', h])

end RpBff
