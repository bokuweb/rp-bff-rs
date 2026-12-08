import RpBff.Bytes

/-!
# M3: the sealed session in cookies (src/cookie.rs: `set_session`, `join_session`,
`clear_session`, `chunk_index`)

With `Storage::Cookie` the session is one AES-GCM sealed string, split over cookies
`__Host-bff-sess.0`, `.1`, ... Browsers cap a cookie at 4096 bytes. The promises:

* what `set_session` writes, `join_session` reads back, whatever else the jar holds;
* `join_session` reads only chunks `0..n-1`, `n` being the count in chunk 0, so a chunk left
  over from another session never changes what is read;
* a chunk cookie is recognised by one spelling of its index only (`.1`, not `.01` or `.+1`);
* after a logout (`clear_session`) there is no session to read.

The sealed value is base64url, so ASCII. The model does not need that: every theorem holds for
any bytes. (The Rust `set_session` does need it, and `expect`s it.)
-/

namespace RpBff.Session

/-- `CHUNK_BYTES`: bytes of value per chunk. -/
def chunkBytes : Nat := 3800

/-- `MAX_CHUNKS`: a session needing more is refused. -/
def maxChunks : Nat := 4

/-- A cookie jar as the browser sends it: (name, value) in the order sent. -/
abbrev Jar := List (Bytes × Bytes)

/-- `Presented::get`: the first cookie of that name. -/
def get (jar : Jar) (name : Bytes) : Option Bytes :=
  (jar.find? fun nv => nv.1 == name).map (·.2)

/-! ## Decimal spelling of an index -/

/-- The decimal digits of `n`, least significant first, none for 0. -/
def digitsRev (n : Nat) : Bytes :=
  if n = 0 then [] else (48 + n % 10).toUInt8 :: digitsRev (n / 10)
termination_by n
decreasing_by omega

/-- `format!("{n}")`. -/
def decimal (n : Nat) : Bytes :=
  if n = 0 then [0x30] else (digitsRev n).reverse

def isDigit (b : UInt8) : Bool := 0x30 ≤ b && b ≤ 0x39

/-- The value of ASCII digits read left to right. -/
def readDigits (ds : Bytes) : Nat := ds.foldl (fun acc d => acc * 10 + (d.toNat - 48)) 0

/-- `str::parse::<usize>()` on a 64-bit target: an optional `+`, then at least one ASCII
digit, and a value that fits. Leading zeros are fine; `-` and anything else are not. -/
def parseUsize (s : Bytes) : Option Nat :=
  let ds := match s with
    | 0x2B :: rest => rest
    | _ => s
  if !ds.isEmpty && ds.all isDigit then
    if readDigits ds < 2 ^ 64 then some (readDigits ds) else none
  else none

/-- `str::strip_prefix`. -/
def stripPrefix : Bytes → Bytes → Option Bytes
  | [], l => some l
  | _ :: _, [] => none
  | p :: ps, b :: bs => if p == b then stripPrefix ps bs else none

/-- `CHUNK_PREFIX`. -/
def chunkPrefix : Bytes := ascii "__Host-bff-sess."

/-- `chunk_name`. -/
def chunkName (i : Nat) : Bytes := chunkPrefix ++ decimal i

/-- `chunk_index`: parse the suffix, then insist the name is the one spelling `chunk_name`
gives that index. -/
def chunkIndex (name : Bytes) : Option Nat :=
  match stripPrefix chunkPrefix name with
  | none => none
  | some suffix =>
    match parseUsize suffix with
    | none => none
    | some i => if chunkName i == name then some i else none

theorem digitsRev_value (n : Nat) :
    (digitsRev n).foldr (fun d acc => acc * 10 + (d.toNat - 48)) 0 = n := by
  induction n using Nat.strongRecOn with
  | _ n ih =>
    unfold digitsRev
    by_cases h : n = 0
    · simp [h]
    · simp only [h, ↓reduceIte, List.foldr_cons]
      rw [ih (n / 10) (by omega)]
      simp only [UInt8.toNat_ofNat']
      omega

theorem readDigits_decimal (n : Nat) : readDigits (decimal n) = n := by
  unfold decimal
  by_cases h : n = 0
  · simp [h, readDigits]
  · simp only [h, ↓reduceIte, readDigits, List.foldl_reverse]
    exact digitsRev_value n

theorem decimal_injective {i j : Nat} (h : decimal i = decimal j) : i = j := by
  have := congrArg readDigits h
  rwa [readDigits_decimal, readDigits_decimal] at this

theorem chunkName_injective {i j : Nat} (h : chunkName i = chunkName j) : i = j :=
  decimal_injective (List.append_cancel_left h)

theorem stripPrefix_spec {p l r : Bytes} (h : stripPrefix p l = some r) : l = p ++ r := by
  induction p generalizing l with
  | nil => simp [stripPrefix] at h; simp [h]
  | cons c ps ih =>
    cases l with
    | nil => simp [stripPrefix] at h
    | cons b bs =>
      simp only [stripPrefix] at h
      split at h
      · rename_i hb
        simp only [beq_iff_eq] at hb
        subst hb
        simp [ih h]
      · simp at h

/-! ## M3: `chunk_index` -/

/-- A name is read as a chunk only in its one canonical spelling. So two cookies that are
both chunk `i` have the same name: `.01`, `.+1` and the like are never chunks. -/
theorem chunkIndex_canonical {name : Bytes} {i : Nat} (h : chunkIndex name = some i) :
    name = chunkName i := by
  unfold chunkIndex at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · rename_i i' _
      split at h
      · rename_i heq
        simp only [beq_iff_eq] at heq
        simp only [Option.some.injEq] at h
        subst h
        exact heq.symm
      · simp at h

theorem chunkIndex_unique {n₁ n₂ : Bytes} {i : Nat}
    (h₁ : chunkIndex n₁ = some i) (h₂ : chunkIndex n₂ = some i) : n₁ = n₂ := by
  rw [chunkIndex_canonical h₁, chunkIndex_canonical h₂]


/-! ## Chunking -/

/-- `value.as_bytes().chunks(CHUNK_BYTES)`. -/
def chunk : List α → List (List α)
  | [] => []
  | b :: bs => (b :: bs).take chunkBytes :: chunk ((b :: bs).drop chunkBytes)
termination_by l => l.length
decreasing_by simp [chunkBytes]; omega

theorem chunk_flatten (l : List α) : (chunk l).flatten = l := by
  fun_induction chunk l with
  | case1 => simp
  | case2 b bs ih =>
    simp only [List.flatten_cons, ih]
    exact List.take_append_drop _ _

theorem chunk_length (l : List α) :
    (chunk l).length = (l.length + chunkBytes - 1) / chunkBytes := by
  fun_induction chunk l with
  | case1 => simp [chunkBytes]
  | case2 b bs ih =>
    simp only [List.length_cons, ih, List.length_drop] at *
    simp only [chunkBytes] at *
    omega

theorem chunk_le (l : List α) : ∀ c ∈ chunk l, c.length ≤ chunkBytes := by
  fun_induction chunk l with
  | case1 => simp
  | case2 b bs ih =>
    intro c hc
    rcases List.mem_cons.mp hc with rfl | hc
    · simp only [List.length_take]; exact Nat.min_le_left _ _
    · exact ih c hc

/-! ## `set_session`, `join_session`, `clear_session` -/

/-- A change to the browser's cookies. -/
inductive Change where
  | set (name value : Bytes)
  | remove (name : Bytes)

def Change.name : Change → Bytes
  | .set n _ => n
  | .remove n => n

/-- The browser applies one `Set-Cookie`: a cookie has one value per name, so a set
replaces any cookie of that name and a removal drops it. -/
def apply1 (jar : Jar) : Change → Jar
  | .set n v => (n, v) :: jar.filter fun nv => nv.1 != n
  | .remove n => jar.filter fun nv => nv.1 != n

def applyAll (jar : Jar) (cs : List Change) : Jar := cs.foldl apply1 jar

/-- The `Set` lines for chunks `i`, `i+1`, ... -/
def setChunks (i : Nat) : List Bytes → List Change
  | [] => []
  | c :: cs => .set (chunkName i) c :: setChunks (i + 1) cs

/-- `set_session`. `None` when the session needs more than `MAX_CHUNKS` chunks. -/
def setSession (sealed : Bytes) (jar : Jar) : Option (List Change) :=
  let count := (sealed.length + 2 + chunkBytes - 1) / chunkBytes
  if count > maxChunks then none
  else
    let value := decimal count ++ 0x2E :: sealed
    let chunks := chunk value
    let stale := (jar.filterMap fun nv => chunkIndex nv.1).filter (· ≥ chunks.length)
    some (setChunks 0 chunks ++ stale.map fun i => .remove (chunkName i))

/-- One digit `1..9`: the count in front of the sealed value. -/
def readCount : Bytes → Option Nat
  | [d] => if 0x31 ≤ d && d ≤ 0x39 then some (d.toNat - 48) else none
  | _ => none

/-- The count and the rest of chunk 0, as `join_session` reads them. -/
def readHead (jar : Jar) : Option (Nat × Bytes) :=
  match get jar (chunkName 0) with
  | none => none
  | some first =>
    match splitOnce 0x2E first with
    | none => none
    | some (count, head) =>
      match readCount count with
      | none => none
      | some n => some (n, head)

/-- `for i in 1..count { sealed.push_str(presented.get(&chunk_name(i))?) }`, here for the
`k` chunks from `i`. -/
def joinFrom (jar : Jar) : Nat → Nat → Bytes → Option Bytes
  | _, 0, acc => some acc
  | i, k + 1, acc =>
    match get jar (chunkName i) with
    | none => none
    | some v => joinFrom jar (i + 1) k (acc ++ v)

/-- `join_session`. -/
def joinSession (jar : Jar) : Option Bytes :=
  match readHead jar with
  | none => none
  | some (count, head) => if count > maxChunks then none else joinFrom jar 1 (count - 1) head

/-- `clear_session`'s indexes: sorted, each once. -/
def insertUniq (x : Nat) : List Nat → List Nat
  | [] => [x]
  | y :: ys => if x < y then x :: y :: ys else if x = y then y :: ys else y :: insertUniq x ys

def sortedUniq (l : List Nat) : List Nat := l.foldl (fun acc x => insertUniq x acc) []

/-- `clear_session`: remove every chunk the browser sent. -/
def clearSession (jar : Jar) : List Change :=
  (sortedUniq (jar.filterMap fun nv => chunkIndex nv.1)).map fun i => .remove (chunkName i)


/-! ## Facts about the jar -/

theorem get_cons (k v : Bytes) (rest : Jar) (m : Bytes) :
    get ((k, v) :: rest) m = if k == m then some v else get rest m := by
  unfold get
  by_cases h : k == m
  · simp [List.find?_cons_of_pos, h]
  · simp [List.find?_cons_of_neg, h]

theorem get_filter_ne {m n : Bytes} (h : m ≠ n) (jar : Jar) :
    get (jar.filter fun nv => nv.1 != n) m = get jar m := by
  induction jar with
  | nil => simp [get]
  | cons nv rest ih =>
    obtain ⟨k, v⟩ := nv
    rw [List.filter_cons]
    by_cases hk : k = n
    · subst hk
      have hkm : (k == m) = false := by
        rw [beq_eq_false_iff_ne]; exact fun e => h e.symm
      simp [get_cons, hkm, ih]
    · have : (k != n) = true := by simpa using hk
      simp [this, get_cons, ih]

theorem get_apply1_other {m : Bytes} {c : Change} (h : c.name ≠ m) (jar : Jar) :
    get (apply1 jar c) m = get jar m := by
  cases c with
  | set n v =>
    simp only [Change.name] at h
    simp [apply1, get_cons, h, get_filter_ne (Ne.symm h)]
  | remove n =>
    simp only [Change.name] at h
    simp only [apply1]
    exact get_filter_ne (Ne.symm h) jar

theorem get_apply1_set (n v : Bytes) (jar : Jar) : get (apply1 jar (.set n v)) n = some v := by
  simp [apply1, get_cons]

theorem get_applyAll_untouched {m : Bytes} (cs : List Change) (h : ∀ c ∈ cs, c.name ≠ m)
    (jar : Jar) : get (applyAll jar cs) m = get jar m := by
  induction cs generalizing jar with
  | nil => simp [applyAll]
  | cons c cs ih =>
    simp only [applyAll, List.foldl_cons] at ih ⊢
    rw [ih (fun c' hc' => h c' (by simp [hc']))]
    exact get_apply1_other (h c (by simp)) jar

theorem setChunks_name {i : Nat} {cs : List Bytes} {c : Change} (h : c ∈ setChunks i cs) :
    ∃ k, c.name = chunkName (i + k) := by
  induction cs generalizing i with
  | nil => simp [setChunks] at h
  | cons x xs ih =>
    simp only [setChunks, List.mem_cons] at h
    rcases h with rfl | h
    · exact ⟨0, by simp [Change.name]⟩
    · obtain ⟨k, hk⟩ := ih h
      exact ⟨k + 1, by rw [hk, Nat.add_assoc, Nat.add_comm k 1, ← Nat.add_assoc]⟩

/-- The `Set` lines for chunks `i..` leave the browser holding exactly those chunks. -/
theorem get_applyAll_setChunks (cs : List Bytes) (i : Nat) (jar : Jar) (j : Nat)
    (hj : j < cs.length) :
    get (applyAll jar (setChunks i cs)) (chunkName (i + j)) = some cs[j] := by
  induction cs generalizing i jar j with
  | nil => simp at hj
  | cons x xs ih =>
    cases j with
    | zero =>
      simp only [setChunks, applyAll, List.foldl_cons] at ih ⊢
      have hrest : get (List.foldl apply1 (apply1 jar (.set (chunkName i) x)) (setChunks (i + 1) xs))
          (chunkName (i + 0)) = get (apply1 jar (.set (chunkName i) x)) (chunkName (i + 0)) := by
        have := get_applyAll_untouched (m := chunkName (i + 0)) (setChunks (i + 1) xs) ?_
          (apply1 jar (.set (chunkName i) x))
        · exact this
        · intro c hc hname
          obtain ⟨k, hk⟩ := setChunks_name hc
          have := chunkName_injective (hk.symm.trans hname)
          omega
      simp only [Nat.add_zero] at hrest ⊢
      rw [hrest, get_apply1_set]
      simp
    | succ j =>
      simp only [setChunks, applyAll, List.foldl_cons] at ih ⊢
      have := ih (i + 1) (apply1 jar (.set (chunkName i) x)) j (by simpa using hj)
      rw [show i + (j + 1) = i + 1 + j by omega]
      simpa using this

theorem joinFrom_of_chunks (jar : Jar) (ys : List Bytes) :
    ∀ (i : Nat) (acc : Bytes),
      (∀ j (hj : j < ys.length), get jar (chunkName (i + j)) = some ys[j]) →
      joinFrom jar i ys.length acc = some (acc ++ ys.flatten) := by
  induction ys with
  | nil => intro i acc _; simp [joinFrom]
  | cons y ys ih =>
    intro i acc h
    have h0 := h 0 (by simp)
    simp only [Nat.add_zero, List.getElem_cons_zero] at h0
    simp only [List.length_cons, joinFrom, h0]
    rw [ih (i + 1) (acc ++ y) (fun j hj => by
      have := h (j + 1) (by simpa using hj)
      rw [show i + 1 + j = i + (j + 1) by omega]
      simpa using this)]
    simp

theorem joinFrom_congr (jar₁ jar₂ : Jar) (k : Nat) :
    ∀ (i : Nat) (acc : Bytes),
      (∀ j, j < k → get jar₁ (chunkName (i + j)) = get jar₂ (chunkName (i + j))) →
      joinFrom jar₁ i k acc = joinFrom jar₂ i k acc := by
  induction k with
  | zero => intro i acc _; simp [joinFrom]
  | succ k ih =>
    intro i acc h
    have h0 := h 0 (by omega)
    simp only [Nat.add_zero] at h0
    simp only [joinFrom, h0]
    cases get jar₂ (chunkName i) with
    | none => rfl
    | some v =>
      exact ih (i + 1) (acc ++ v) (fun j hj => by
        have := h (j + 1) (by omega)
        rw [show i + 1 + j = i + (j + 1) by omega]
        exact this)


/-! ## M3 theorems -/

theorem applyAll_append (jar : Jar) (a b : List Change) :
    applyAll jar (a ++ b) = applyAll (applyAll jar a) b := by
  simp [applyAll, List.foldl_append]

theorem decimal_small (n : Nat) (h1 : 1 ≤ n) (h4 : n ≤ 4) : decimal n = [(48 + n).toUInt8] := by
  have : n = 1 ∨ n = 2 ∨ n = 3 ∨ n = 4 := by omega
  rcases this with rfl | rfl | rfl | rfl <;> simp [decimal, digitsRev]

theorem value_chunks_length (sealed : Bytes) (n : Nat) (h1 : 1 ≤ n) (h4 : n ≤ 4)
    (hn : n = (sealed.length + 2 + chunkBytes - 1) / chunkBytes) :
    (chunk (decimal n ++ 0x2E :: sealed)).length = n := by
  rw [chunk_length, decimal_small n h1 h4]
  simp only [List.singleton_append, List.length_cons]
  rw [hn]

theorem chunk_two (a b : UInt8) (l : Bytes) :
    chunk (a :: b :: l) = (a :: b :: l.take 3798) :: chunk (l.drop 3798) := by
  rw [chunk]; simp [chunkBytes]

/-- What `setSession` returns when it does not refuse: the chunks of `<n>.<sealed>` set in
order, then the removal of stale higher chunks, each of which the jar held. -/
theorem setSession_spec {sealed : Bytes} {jar : Jar} {changes : List Change}
    (h : setSession sealed jar = some changes) :
    ∃ n : Nat, 1 ≤ n ∧ n ≤ maxChunks ∧ n = (sealed.length + 2 + chunkBytes - 1) / chunkBytes ∧
      ∃ stale : List Nat,
        (∀ i ∈ stale, n ≤ i ∧ ∃ v, (chunkName i, v) ∈ jar) ∧
        (∀ nv ∈ jar, ∀ i, chunkIndex nv.1 = some i → n ≤ i → i ∈ stale) ∧
        changes = setChunks 0 (chunk (decimal n ++ 0x2E :: sealed)) ++
          stale.map fun i => .remove (chunkName i) := by
  unfold setSession at h
  simp only at h
  split at h
  · simp at h
  · rename_i hc
    simp only [Option.some.injEq] at h
    subst h
    have hn4 : (sealed.length + 2 + chunkBytes - 1) / chunkBytes ≤ maxChunks := by
      simpa using hc
    have hn1 : 1 ≤ (sealed.length + 2 + chunkBytes - 1) / chunkBytes := by
      simp only [chunkBytes]; omega
    have hlen := value_chunks_length sealed _ hn1 (by simpa [maxChunks] using hn4) rfl
    refine ⟨_, hn1, hn4, rfl, _, ?_, ?_, rfl⟩
    · intro i hi
      simp only [List.mem_filter, List.mem_filterMap, decide_eq_true_eq] at hi
      obtain ⟨⟨nv, hnv, hidx⟩, hge⟩ := hi
      refine ⟨by omega, nv.2, ?_⟩
      have := chunkIndex_canonical hidx
      rw [← this]
      exact hnv
    · intro nv hnv i hidx hge
      simp only [List.mem_filter, List.mem_filterMap, decide_eq_true_eq]
      exact ⟨⟨nv, hnv, hidx⟩, by omega⟩


/-- What `set_session` writes, `join_session` reads back, whatever else the jar holds. -/
theorem join_set {sealed : Bytes} {jar : Jar} {changes : List Change}
    (h : setSession sealed jar = some changes) :
    joinSession (applyAll jar changes) = some sealed := by
  obtain ⟨n, hn1, hn4, hn, stale, hstale, _, rfl⟩ := setSession_spec h
  have hn4' : n ≤ 4 := hn4
  have hlen := value_chunks_length sealed n hn1 hn4' hn
  have hshape : chunk (decimal n ++ 0x2E :: sealed) =
      ((48 + n).toUInt8 :: 0x2E :: sealed.take 3798) :: chunk (sealed.drop 3798) := by
    rw [decimal_small n hn1 hn4']
    exact chunk_two _ _ _
  rw [hshape] at hlen ⊢
  generalize hrest : chunk (sealed.drop 3798) = rest at hlen ⊢
  simp only [List.length_cons] at hlen
  -- the browser's jar once the sets and then the removals are applied
  rw [applyAll_append]
  have hget : ∀ j (hj : j < rest.length + 1),
      get (applyAll (applyAll jar (setChunks 0 (((48 + n).toUInt8 :: 0x2E :: sealed.take 3798) :: rest)))
        (stale.map fun i => .remove (chunkName i))) (chunkName (0 + j)) =
      some (((48 + n).toUInt8 :: 0x2E :: sealed.take 3798) :: rest)[j] := by
    intro j hj
    rw [get_applyAll_untouched]
    · exact get_applyAll_setChunks _ 0 jar j (by simpa using hj)
    · intro c hc hname
      simp only [List.mem_map] at hc
      obtain ⟨i, hi, rfl⟩ := hc
      have := chunkName_injective hname
      have := (hstale i hi).1
      omega
  generalize applyAll (applyAll jar (setChunks 0 _)) _ = jar' at hget
  have hcases : n = 1 ∨ n = 2 ∨ n = 3 ∨ n = 4 := by omega
  have hsplit : splitOnce 0x2E ((48 + n).toUInt8 :: 0x2E :: sealed.take 3798) =
      some ([(48 + n).toUInt8], sealed.take 3798) := by
    rcases hcases with rfl | rfl | rfl | rfl <;> simp [splitOnce]
  have hcount : readCount [(48 + n).toUInt8] = some n := by
    rcases hcases with rfl | rfl | rfl | rfl <;> simp [readCount]
  have h0 := hget 0 (by omega)
  simp only [Nat.add_zero, List.getElem_cons_zero] at h0
  have hrh : readHead jar' = some (n, sealed.take 3798) := by
    unfold readHead
    rw [h0]
    simp only [hsplit, hcount]
  unfold joinSession
  rw [hrh]
  have hmax : ¬ n > maxChunks := by simp only [maxChunks]; omega
  simp only [hmax, ↓reduceIte]
  rw [show n - 1 = rest.length by omega]
  rw [joinFrom_of_chunks jar' rest 1 _ (fun j hj => by
    have := hget (j + 1) (by omega)
    rw [show 1 + j = 0 + (j + 1) by omega]
    simpa using this)]
  rw [← hrest, chunk_flatten, List.take_append_drop]


theorem readCount_range {c : Bytes} {n : Nat} (h : readCount c = some n) : 1 ≤ n ∧ n ≤ 9 := by
  unfold readCount at h
  split at h
  · rename_i d
    split at h
    · rename_i hd
      simp only [Option.some.injEq] at h
      subst h
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hd
      obtain ⟨h1, h2⟩ := hd
      constructor <;> byte_omega
    · simp at h
  · simp at h

theorem readHead_pos {jar : Jar} {n : Nat} {head : Bytes} (h : readHead jar = some (n, head)) :
    1 ≤ n := by
  unfold readHead at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · split at h
      · simp at h
      · rename_i hc
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, _⟩ := h
        exact (readCount_range hc).1

/-- `join_session` reads chunk 0, and then only chunks `1..n-1`, `n` being the count at the
front of chunk 0. A jar that holds the same cookies under those names gives the same
answer, whatever else it holds: a chunk left over from another session, a chunk named
`.01`, any other cookie. -/
theorem join_ignores_other_cookies {jar₁ jar₂ : Jar} {n : Nat} {head : Bytes}
    (hhead : readHead jar₁ = some (n, head))
    (hagree : ∀ i, i < n → get jar₁ (chunkName i) = get jar₂ (chunkName i)) :
    joinSession jar₂ = joinSession jar₁ := by
  have hpos := readHead_pos hhead
  have h0 := hagree 0 (by omega)
  have hhead₂ : readHead jar₂ = readHead jar₁ := by
    unfold readHead
    rw [h0]
  unfold joinSession
  rw [hhead₂, hhead]
  simp only
  split
  · rfl
  · exact (joinFrom_congr jar₂ jar₁ (n - 1) 1 head (fun j hj => by
      have := hagree (1 + j) (by omega)
      exact this.symm))

/-- A session is refused exactly when it would need more than `MAX_CHUNKS` chunks, with the
`<n>.` in front taking two bytes of the last. -/
theorem setSession_refuses_iff (sealed : Bytes) (jar : Jar) :
    setSession sealed jar = none ↔ 15198 < sealed.length := by
  unfold setSession
  simp only [chunkBytes, maxChunks]
  by_cases hc : (sealed.length + 2 + 3800 - 1) / 3800 > 4
  · simp only [hc, ↓reduceIte, true_iff]; omega
  · simp only [hc, ↓reduceIte, reduceCtorEq, false_iff]; omega

theorem setChunks_mem {i : Nat} {cs : List Bytes} {nm v : Bytes}
    (h : Change.set nm v ∈ setChunks i cs) : v ∈ cs := by
  induction cs generalizing i with
  | nil => simp [setChunks] at h
  | cons x xs ih =>
    simp only [setChunks, List.mem_cons, Change.set.injEq] at h
    rcases h with ⟨_, rfl⟩ | h
    · simp
    · exact List.mem_cons_of_mem _ (ih h)

/-- No cookie `set_session` writes is over `CHUNK_BYTES`, so each fits a browser's cookie. -/
theorem setSession_chunks_bounded {sealed : Bytes} {jar : Jar} {changes : List Change}
    (h : setSession sealed jar = some changes) :
    ∀ nm v, Change.set nm v ∈ changes → v.length ≤ 3800 := by
  obtain ⟨n, _, _, _, stale, _, _, rfl⟩ := setSession_spec h
  intro nm v hv
  rcases List.mem_append.mp hv with hv | hv
  · exact chunk_le _ v (setChunks_mem hv)
  · simp at hv

/-- A write removes only the higher chunks the browser sent, never a chunk it just set and
never another cookie. -/
theorem setSession_removes_only_stale {sealed : Bytes} {jar : Jar} {changes : List Change}
    (h : setSession sealed jar = some changes) :
    ∃ n, 1 ≤ n ∧ n ≤ maxChunks ∧ n = (sealed.length + 2 + chunkBytes - 1) / chunkBytes ∧ ∀ nm, Change.remove nm ∈ changes →
      ∃ i v, n ≤ i ∧ nm = chunkName i ∧ (nm, v) ∈ jar := by
  obtain ⟨n, h1, h4, hn, stale, hstale, _, rfl⟩ := setSession_spec h
  refine ⟨n, h1, h4, hn, fun nm hnm => ?_⟩
  rcases List.mem_append.mp hnm with hnm | hnm
  · -- a `remove` is never among the sets
    exfalso
    have : ∀ (i : Nat) (cs : List Bytes), Change.remove nm ∈ setChunks i cs → False := by
      intro i cs
      induction cs generalizing i with
      | nil => simp [setChunks]
      | cons x xs ih => simpa [setChunks] using ih (i + 1)
    exact this _ _ hnm
  · simp only [List.mem_map, Change.remove.injEq] at hnm
    obtain ⟨i, hi, rfl⟩ := hnm
    obtain ⟨hge, v, hv⟩ := hstale i hi
    exact ⟨i, v, hge, rfl, hv⟩

/-! ### Logout -/

theorem mem_insertUniq {x y : Nat} {l : List Nat} : y ∈ insertUniq x l ↔ y = x ∨ y ∈ l := by
  induction l with
  | nil => simp [insertUniq]
  | cons z zs ih =>
    unfold insertUniq
    split
    · simp
    · split
      · rename_i _ hxz
        subst hxz
        simp
      · simp [ih]
        grind

theorem mem_sortedUniq {l : List Nat} {y : Nat} : y ∈ sortedUniq l ↔ y ∈ l := by
  have : ∀ (acc : List Nat), y ∈ l.foldl (fun a x => insertUniq x a) acc ↔ y ∈ l ∨ y ∈ acc := by
    induction l with
    | nil => simp
    | cons x xs ih =>
      intro acc
      simp only [List.foldl_cons, ih, mem_insertUniq, List.mem_cons]
      grind
  simpa [sortedUniq] using this []

theorem get_filter_self (n : Bytes) (jar : Jar) :
    get (jar.filter fun nv => nv.1 != n) n = none := by
  induction jar with
  | nil => simp [get]
  | cons nv rest ih =>
    obtain ⟨k, v⟩ := nv
    rw [List.filter_cons]
    by_cases hk : k = n
    · subst hk; simpa using ih
    · have : (k != n) = true := by simpa using hk
      have hkn : (k == n) = false := by simpa using hk
      simp [this, get_cons, hkn, ih]

/-- A list of removals leaves no cookie of a name it removes, and none that was not there. -/
theorem get_applyAll_removes {m : Bytes} (cs : List Change)
    (hall : ∀ c ∈ cs, ∃ n, c = .remove n) (jar : Jar)
    (h : get jar m = none ∨ Change.remove m ∈ cs) : get (applyAll jar cs) m = none := by
  induction cs generalizing jar with
  | nil => simpa [applyAll] using h
  | cons c cs ih =>
    obtain ⟨n, rfl⟩ := hall c (by simp)
    simp only [applyAll, List.foldl_cons] at ih ⊢
    apply ih (fun c' hc' => hall c' (by simp [hc']))
    by_cases hmn : m = n
    · subst hmn
      left
      exact get_filter_self m jar
    · rcases h with h | h
      · left
        simp only [apply1]
        rw [get_filter_ne hmn, h]
      · right
        simp only [List.mem_cons, Change.remove.injEq] at h
        rcases h with rfl | h
        · exact absurd rfl hmn
        · exact h

/-- After `clear_session`'s removals are applied there is no session to read. -/
theorem clear_then_no_session (jar : Jar) :
    joinSession (applyAll jar (clearSession jar)) = none := by
  have hnone : get (applyAll jar (clearSession jar)) (chunkName 0) = none := by
    apply get_applyAll_removes
    · intro c hc
      simp only [clearSession, List.mem_map] at hc
      obtain ⟨i, _, rfl⟩ := hc
      exact ⟨_, rfl⟩
    · by_cases hex : get jar (chunkName 0) = none
      · exact Or.inl hex
      · right
        obtain ⟨v, hv⟩ := Option.ne_none_iff_exists'.mp hex
        unfold get at hv
        obtain ⟨nv, hnv, rfl⟩ := Option.map_eq_some_iff.mp hv
        have hmem := List.mem_of_find?_eq_some hnv
        have hname : nv.1 = chunkName 0 := by simpa using List.find?_some hnv
        have hidx : chunkIndex nv.1 = some 0 := by rw [hname]; decide
        simp only [clearSession, List.mem_map]
        refine ⟨0, mem_sortedUniq.mpr (List.mem_filterMap.mpr ⟨nv, hmem, hidx⟩), rfl⟩
  unfold joinSession readHead
  rw [hnone]

/-- A logout removes only chunk cookies the browser sent. -/
theorem clear_removes_only_sent_chunks {jar : Jar} {nm : Bytes}
    (h : Change.remove nm ∈ clearSession jar) : ∃ i v, nm = chunkName i ∧ (nm, v) ∈ jar := by
  simp only [clearSession, List.mem_map, Change.remove.injEq] at h
  obtain ⟨i, hi, rfl⟩ := h
  obtain ⟨nv, hnv, hidx⟩ := List.mem_filterMap.mp (mem_sortedUniq.mp hi)
  have := chunkIndex_canonical hidx
  exact ⟨i, nv.2, rfl, by rw [← this]; exact hnv⟩

/-- A write leaves the browser no chunk cookie it sent above the new session's last chunk
(`join_set` already says such a chunk would be ignored; this says it is gone). -/
theorem setSession_clears_stale {sealed : Bytes} {jar : Jar} {changes : List Change}
    (h : setSession sealed jar = some changes) :
    ∃ n, 1 ≤ n ∧ n ≤ maxChunks ∧ n = (sealed.length + 2 + chunkBytes - 1) / chunkBytes ∧
      ∀ nm v i, (nm, v) ∈ jar → chunkIndex nm = some i → n ≤ i →
      get (applyAll jar changes) nm = none := by
  obtain ⟨n, h1, h4, hn, stale, _, hcomplete, rfl⟩ := setSession_spec h
  refine ⟨n, h1, h4, hn, fun nm v i hmem hidx hge => ?_⟩
  rw [applyAll_append]
  apply get_applyAll_removes
  · intro c hc
    simp only [List.mem_map] at hc
    obtain ⟨i, _, rfl⟩ := hc
    exact ⟨_, rfl⟩
  · right
    have hi := hcomplete (nm, v) hmem i hidx hge
    have hname := chunkIndex_canonical hidx
    simp only [List.mem_map]
    exact ⟨i, hi, by rw [hname]⟩

end RpBff.Session
