/-!
# M4: redeeming a pending login (a model of the design, not of the code)

Store mode keeps each started login in the store under `LoginKey::of(secret)`, the SHA-256 of
a secret that only the login cookie in the starting browser holds (src/lib.rs `start_login`).
The callback finds the login with `take_login(key)` (src/store/mod.rs, `postgres.rs`,
`dynamodb.rs`), which reads and deletes in one step, and then mints a session.

The promises, under the three assumptions below:

1. each started login yields at most one session, under any interleaving of callbacks;
2. a callback redeems a login only for a browser that holds that login's secret, so the
   `state` and `code` of an intercepted callback URL do not redeem it.

Assumptions (the model's, not proved):

* **A1** the key is a collision-free image of the secret that does not give the secret back
  (`hash` is injective, and no token other than a secret hashes to a stored key);
* **A2** a secret reaches only the browser that started the login, in its cookie, and no URL
  carries it, so an attacker who sees callback URLs never knows a victim's secret;
* **A3** `take_login` is atomic. `Step` below is that. `StepNA` is the same system with
  a non-atomic get-then-delete, and `non_atomic_redeems_twice` is the interleaving that redeems
  a login twice, which is why `take_login` has to be one atomic operation in every store.

Out of scope: the OP's single-use code, PKCE, the ID token, cookie mode (there the cookie is
the whole login, and what stops a replay is the OP).
-/

namespace RpBff.Login

abbrev Browser := Nat

/-- What can be written down and sent. -/
inductive Tok where
  /-- The OAuth `state`: in the callback URL. -/
  | state (login : Nat)
  /-- The authorization `code`: in the callback URL. -/
  | code (login : Nat)
  /-- The login cookie's secret: never in a URL. -/
  | secret (login : Nat)
  /-- Anything else a client can make up. -/
  | junk (n : Nat)
  deriving DecidableEq

/-- Store keys. -/
inductive Key where
  | ofSecret (login : Nat)
  | other (t : Tok)
  deriving DecidableEq

/-- `LoginKey::of`, symbolically: a secret hashes to its own key, and any other token to a key
that no login is stored under (A1). -/
def hash : Tok → Key
  | .secret j => .ofSecret j
  | t => .other t

theorem hash_injective {x y : Tok} (h : hash x = hash y) : x = y := by
  cases x <;> cases y <;> simp_all [hash]

theorem hash_eq_ofSecret {x : Tok} {j : Nat} (h : hash x = Key.ofSecret j) : x = .secret j := by
  cases x <;> simp_all [hash]

/-- The world: the logins started and by whom, the logins still in the store, and the
sessions minted and for whom. -/
structure St where
  started : List (Nat × Browser)
  store : List Nat
  minted : List (Nat × Browser)

def St.init : St := ⟨[], [], []⟩

/-- What a browser can put in a callback (A2): everything public, and a secret only if it is
the browser that started that login. -/
def Knows (s : St) (b : Browser) : Tok → Prop
  | .secret j => (j, b) ∈ s.started
  | _ => True

/-- One step with an atomic `take_login`. The callback presents a token `x` as the login
cookie's secret; the store gives the login keyed by `hash x`, if any, and drops it in the same
step. -/
inductive Step : St → St → Prop
  /-- `start_login`: a new login, in the store under its secret's hash. -/
  | start (s : St) (b : Browser) (j : Nat) (hfresh : ∀ e ∈ s.started, e.1 ≠ j) :
      Step s { s with started := (j, b) :: s.started, store := j :: s.store }
  /-- A callback whose `take_login` finds login `j`, and mints a session. -/
  | callback (s : St) (b : Browser) (x : Tok) (j : Nat) (hknows : Knows s b x)
      (hkey : hash x = Key.ofSecret j) (hin : j ∈ s.store) :
      Step s { s with store := s.store.filter (· ≠ j), minted := (j, b) :: s.minted }

inductive Reachable : St → Prop
  | init : Reachable St.init
  | step {s s' : St} : Reachable s → Step s s' → Reachable s'

/-- A callback that redeems login `j` presented its secret, and only the browser that started
`j` knows it. -/
theorem callback_needs_the_secret {s : St} {b : Browser} {x : Tok} {j : Nat}
    (hknows : Knows s b x) (hkey : hash x = Key.ofSecret j) : (j, b) ∈ s.started := by
  have := hash_eq_ofSecret hkey
  subst this
  exact hknows

/-- The `state` and `code` in a callback URL key no login. -/
theorem url_tokens_key_no_login (i j : Nat) :
    hash (.state i) ≠ Key.ofSecret j ∧ hash (.code i) ≠ Key.ofSecret j := by
  simp [hash]

/-- The invariant all reachable worlds keep. -/
structure Inv (s : St) : Prop where
  /-- Whoever finished a login started it. -/
  minted_started : ∀ e ∈ s.minted, e ∈ s.started
  /-- A login that has minted a session is no longer in the store. -/
  minted_gone : ∀ e ∈ s.minted, e.1 ∉ s.store
  /-- No login minted twice. -/
  once : (s.minted.map Prod.fst).Nodup

theorem inv_init : Inv St.init := by
  refine ⟨?_, ?_, ?_⟩ <;> simp [St.init]

theorem inv_step {s s' : St} (hi : Inv s) (h : Step s s') : Inv s' := by
  cases h with
  | start b j hfresh =>
    refine ⟨?_, ?_, ?_⟩
    · intro e he
      exact List.mem_cons_of_mem _ (hi.minted_started e he)
    · intro e he hmem
      simp only [List.mem_cons] at hmem
      rcases hmem with h | h
      · -- the fresh id was never minted: minted ⊆ started
        exact hfresh e (hi.minted_started e he) h
      · exact hi.minted_gone e he h
    · simpa using hi.once
  | callback b x j hknows hkey hin =>
    refine ⟨?_, ?_, ?_⟩
    · intro e he
      simp only [List.mem_cons] at he
      rcases he with rfl | he
      · exact callback_needs_the_secret hknows hkey
      · exact hi.minted_started e he
    · intro e he hmem
      simp only [List.mem_cons] at he
      rcases he with rfl | he
      · simp at hmem
      · have := hi.minted_gone e he
        simp only [List.mem_filter, decide_eq_true_eq] at hmem
        exact this hmem.1
    · simp only [List.map_cons, List.nodup_cons]
      refine ⟨?_, hi.once⟩
      intro hmem
      obtain ⟨e, he, hej⟩ := List.mem_map.mp hmem
      exact hi.minted_gone e he (hej ▸ hin)

theorem reachable_inv {s : St} (h : Reachable s) : Inv s := by
  induction h with
  | init => exact inv_init
  | step _ hstep ih => exact inv_step ih hstep

/-- Each started login yields at most one session, under any interleaving of callbacks. -/
theorem at_most_one_session {s : St} (h : Reachable s) : (s.minted.map Prod.fst).Nodup :=
  (reachable_inv h).once

/-- The browser a session was minted for is the one that started that login: it held the
login cookie's secret. A callback URL alone (its `state` and `code`) redeems nothing. -/
theorem redeemed_only_by_the_starter {s : St} (h : Reachable s) :
    ∀ e ∈ s.minted, e ∈ s.started :=
  (reachable_inv h).minted_started

/-- A browser that did not start login `j` has no step that redeems `j`, whatever it presents
and whatever the attacker saw: the same fact about one step. -/
theorem no_step_redeems_for_a_stranger {s s' : St} (h : Step s s') {b : Browser} {j : Nat}
    (hnew : (j, b) ∈ s'.minted) (hold : (j, b) ∉ s.minted) : (j, b) ∈ s.started := by
  cases h with
  | start => simp_all
  | callback b' x j' hknows hkey hin =>
    simp only [List.mem_cons] at hnew
    rcases hnew with h | h
    · simp only [Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact callback_needs_the_secret hknows hkey
    · exact absurd h hold

/-! ## The same system with a non-atomic `take_login` -/

/-- The world with `reads`: a `get` that returned login `j` to browser `b` and whose
`delete` has not run. -/
structure StNA where
  base : St
  reads : List (Nat × Browser)

/-- A non-atomic `take_login`: `get` and then `delete` are two steps, and other steps run
between them. -/
inductive StepNA : StNA → StNA → Prop
  | start (s : StNA) (b : Browser) (j : Nat) (hfresh : ∀ e ∈ s.base.started, e.1 ≠ j) :
      StepNA s { s with base := { s.base with
        started := (j, b) :: s.base.started, store := j :: s.base.store } }
  /-- `get`: the store still holds `j`, and it is handed to the callback. -/
  | get (s : StNA) (b : Browser) (x : Tok) (j : Nat) (hknows : Knows s.base b x)
      (hkey : hash x = Key.ofSecret j) (hin : j ∈ s.base.store) :
      StepNA s { s with reads := (j, b) :: s.reads }
  /-- `delete`, then the session: for a callback that has read the login. -/
  | delete (s : StNA) (j : Nat) (b : Browser) (hread : (j, b) ∈ s.reads) :
      StepNA s { reads := s.reads.erase (j, b), base := { s.base with
        store := s.base.store.filter (· ≠ j), minted := (j, b) :: s.base.minted } }

inductive ReachableNA : StNA → Prop
  | init : ReachableNA ⟨St.init, []⟩
  | step {s s' : StNA} : ReachableNA s → StepNA s s' → ReachableNA s'

/-- Why `take_login` must be atomic: with a get and a delete as separate steps, the browser
that holds the secret presents it twice (a replayed callback), both `get`s see the login, and
both `delete`s then mint a session. One login, two sessions. -/
theorem non_atomic_redeems_twice :
    ∃ s : StNA, ReachableNA s ∧ ¬ (s.base.minted.map Prod.fst).Nodup := by
  let s0 : StNA := ⟨St.init, []⟩
  let s1 : StNA := ⟨⟨[(0, 0)], [0], []⟩, []⟩
  let s2 : StNA := ⟨⟨[(0, 0)], [0], []⟩, [(0, 0)]⟩
  let s3 : StNA := ⟨⟨[(0, 0)], [0], []⟩, [(0, 0), (0, 0)]⟩
  let s4 : StNA := ⟨⟨[(0, 0)], [], [(0, 0)]⟩, [(0, 0)]⟩
  let s5 : StNA := ⟨⟨[(0, 0)], [], [(0, 0), (0, 0)]⟩, []⟩
  have h1 : ReachableNA s1 :=
    .step .init (StepNA.start s0 0 0 (by simp [s0, St.init]))
  have h2 : ReachableNA s2 :=
    .step h1 (StepNA.get s1 0 (.secret 0) 0 (by simp [Knows, s1]) rfl (by simp [s1]))
  have h3 : ReachableNA s3 :=
    .step h2 (StepNA.get s2 0 (.secret 0) 0 (by simp [Knows, s2]) rfl (by simp [s2]))
  have h4 : ReachableNA s4 := .step h3 (StepNA.delete s3 0 0 (by simp [s3]))
  have h5 : ReachableNA s5 := .step h4 (StepNA.delete s4 0 0 (by simp [s4]))
  exact ⟨s5, h5, by simp [s5]⟩

end RpBff.Login
