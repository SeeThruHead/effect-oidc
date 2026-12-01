namespace Endings

abbrev Actor := Nat

structure World where
  times : Nat := 0
  pending : Actor → Option Nat := fun _ => none
  session : Actor → Option Nat := fun _ => none
  raised : Actor → Option Nat := fun _ => none

inductive Event where
  | start (actor : Actor)
  | finish (actor : Actor)
  | endAll
  | raise (actor : Actor)
  | renew (actor : Actor)
deriving Repr, DecidableEq

def put (f : Actor → Option Nat) (actor : Actor) (value : Option Nat) : Actor → Option Nat :=
  fun other => if other = actor then value else f other

def renewed (asOf raised : Nat) : Nat := if asOf + 1 = raised then raised else asOf

def step (w : World) : Event → World
  | .start a => { w with pending := put w.pending a (some w.times) }
  | .finish a =>
    match w.pending a with
    | none => w
    | some n => { w with session := put w.session a (some n), pending := put w.pending a none }
  | .endAll => { w with times := w.times + 1 }
  | .raise a => { w with times := w.times + 1, raised := put w.raised a (some (w.times + 1)) }
  | .renew a =>
    match w.session a, w.raised a with
    | some n, some r => { w with session := put w.session a (some (renewed n r)) }
    | _, _ => w

def run (events : List Event) (w : World) : World := events.foldl step w

def stands (w : World) (a : Actor) : Bool :=
  match w.session a with
  | none => false
  | some n => n == w.times

structure Below (w : World) (a : Actor) : Prop where
  pending : ∀ n, w.pending a = some n → n ≤ w.times
  session : ∀ n, w.session a = some n → n ≤ w.times
  raised : ∀ n, w.raised a = some n → n ≤ w.times

structure Old (bound : Nat) (a : Actor) (w : World) : Prop where
  past : bound < w.times
  pending : ∀ n, w.pending a = some n → n ≤ bound
  session : ∀ n, w.session a = some n → n ≤ bound
  raised : ∀ n, w.raised a = some n → n ≤ bound ∨ bound + 1 < n

theorem begins_below (a : Actor) : Below {} a := by
  constructor <;> intro n h <;> simp at h

theorem step_below (w : World) (e : Event) (a : Actor) (h : Below w a) : Below (step w e) a := by
  have pending := h.pending
  have session := h.session
  have raised := h.raised
  cases e with
  | start b =>
    refine ⟨?_, session, raised⟩
    intro n hn
    simp only [step, put] at hn ⊢
    split at hn
    · simp at hn; omega
    · exact pending n hn
  | finish b =>
    simp only [step]
    split
    · exact h
    · rename_i m hm
      refine ⟨?_, ?_, raised⟩
      · intro n hn
        simp only [put] at hn
        split at hn
        · simp at hn
        · exact pending n hn
      · intro n hn
        simp only [put] at hn
        split at hn
        · rename_i same
          subst same
          simp at hn
          subst hn
          exact pending m hm
        · exact session n hn
  | endAll =>
    refine ⟨?_, ?_, ?_⟩ <;> intro n hn <;> simp only [step] at hn ⊢
    · have := pending n hn; omega
    · have := session n hn; omega
    · have := raised n hn; omega
  | raise b =>
    refine ⟨?_, ?_, ?_⟩ <;> intro n hn <;> simp only [step] at hn ⊢
    · have := pending n hn; omega
    · have := session n hn; omega
    · simp only [put] at hn
      split at hn
      · simp at hn; omega
      · have := raised n hn; omega
  | renew b =>
    simp only [step]
    split
    · rename_i m r hm hr
      refine ⟨pending, ?_, raised⟩
      intro n hn
      simp only [put] at hn
      split at hn
      · rename_i same
        subst same
        have := session m hm
        have := raised r hr
        simp [renewed] at hn
        show n ≤ w.times
        split at hn <;> omega
      · exact session n hn
    · exact h

theorem run_below (events : List Event) (w : World) (a : Actor) (h : Below w a) :
    Below (run events w) a := by
  induction events generalizing w with
  | nil => exact h
  | cons e rest ih => exact ih (step w e) (step_below w e a h)

theorem step_old (bound : Nat) (a : Actor) (w : World) (e : Event) (fresh : e ≠ .start a)
    (h : Old bound a w) : Old bound a (step w e) := by
  have past := h.past
  have pending := h.pending
  have session := h.session
  have raised := h.raised
  cases e with
  | start b =>
    refine ⟨past, ?_, session, raised⟩
    intro n hn
    simp only [step, put] at hn
    split at hn
    · rename_i same
      subst same
      exact absurd rfl fresh
    · exact pending n hn
  | finish b =>
    simp only [step]
    split
    · exact h
    · rename_i m hm
      refine ⟨past, ?_, ?_, raised⟩
      · intro n hn
        simp only [put] at hn
        split at hn
        · simp at hn
        · exact pending n hn
      · intro n hn
        simp only [put] at hn
        split at hn
        · rename_i same
          subst same
          simp at hn
          subst hn
          exact pending m hm
        · exact session n hn
  | endAll =>
    refine ⟨?_, pending, session, raised⟩
    simp only [step]
    omega
  | raise b =>
    refine ⟨?_, pending, session, ?_⟩
    · simp only [step]; omega
    · intro n hn
      simp only [step, put] at hn
      split at hn
      · simp at hn; omega
      · exact raised n hn
  | renew b =>
    simp only [step]
    split
    · rename_i m r hm hr
      refine ⟨past, pending, ?_, raised⟩
      intro n hn
      simp only [put] at hn
      split at hn
      · rename_i same
        subst same
        have := session m hm
        have := raised r hr
        simp [renewed] at hn
        split at hn <;> omega
      · exact session n hn
    · exact h

theorem run_old (bound : Nat) (a : Actor) (events : List Event) (w : World)
    (fresh : ∀ e ∈ events, e ≠ .start a) (h : Old bound a w) : Old bound a (run events w) := by
  induction events generalizing w with
  | nil => exact h
  | cons e rest ih =>
    apply ih
    · intro each member
      exact fresh each (List.mem_cons_of_mem e member)
    · exact step_old bound a w e (fresh e List.mem_cons_self) h

theorem old_does_not_stand (bound : Nat) (a : Actor) (w : World) (h : Old bound a w) :
    stands w a = false := by
  unfold stands
  split
  · rfl
  · rename_i n hn
    have := h.session n hn
    have := h.past
    simp
    omega

theorem an_ending_makes_old (w : World) (a : Actor) (h : Below w a) :
    Old w.times a (step w .endAll) := by
  refine ⟨?_, h.pending, h.session, ?_⟩
  · simp [step]
  · intro n hn
    exact Or.inl (h.raised n hn)

theorem nothing_begun_before_an_ending_stands_after_it (a : Actor) (before after : List Event)
    (fresh : ∀ e ∈ after, e ≠ .start a) :
    stands (run after (step (run before {}) .endAll)) a = false := by
  apply old_does_not_stand
  apply run_old _ _ _ _ fresh
  exact an_ending_makes_old _ _ (run_below before {} a (begins_below a))

theorem anothers_change_ends_it (a b : Actor) (other : a ≠ b) (before after : List Event)
    (fresh : ∀ e ∈ after, e ≠ .start a) :
    stands (run after (step (run before {}) (.raise b))) a = false := by
  have below := run_below before {} a (begins_below a)
  apply old_does_not_stand (run before {}).times
  apply run_old _ _ _ _ fresh
  refine ⟨?_, below.pending, below.session, ?_⟩
  · simp [step]
  · intro n hn
    simp only [step, put] at hn
    split at hn
    · rename_i same
      exact absurd same other
    · exact Or.inl (below.raised n hn)

theorem the_one_that_changed_it_stands (a : Actor) (w : World) (n : Nat)
    (h : w.session a = some n) (current : n = w.times) :
    stands (step (step w (.raise a)) (.renew a)) a = true := by
  subst current
  simp [step, put, h, stands, renewed]

structure Scenario where
  name : String
  start : List Event
  actors : List (List Event)

def scenarios : List Scenario :=
  [ ⟨"a sign-in and an ending", [], [[.start 0, .finish 0], [.endAll]]⟩
  , ⟨"two sign-ins and an ending", [], [[.start 0, .finish 0], [.start 1, .finish 1], [.endAll]]⟩
  , ⟨"a sign-in and two endings", [], [[.start 0, .finish 0], [.endAll], [.endAll]]⟩
  , ⟨"a change and a sign-in", [.start 0, .finish 0], [[.raise 0, .renew 0], [.start 1, .finish 1]]⟩
  , ⟨"a change and an ending", [.start 0, .finish 0], [[.raise 0, .renew 0], [.endAll]]⟩
  , ⟨"two changes", [.start 0, .finish 0, .start 1, .finish 1],
      [[.raise 0, .renew 0], [.raise 1, .renew 1]]⟩ ]

def interleavings : Nat → List (List Event) → List (List Event)
  | 0, _ => [[]]
  | fuel + 1, pending =>
    let live := pending.zipIdx.filter fun (events, _) => !events.isEmpty
    if live.isEmpty then [[]]
    else live.flatMap fun (events, index) =>
      match events with
      | [] => []
      | event :: rest => (interleavings fuel (pending.set index rest)).map (event :: ·)

def quoted (s : String) : String := "\"" ++ s ++ "\""

def list (items : List String) : String := "[" ++ ", ".intercalate items ++ "]"

def eventJson : Event → String
  | .start a => list [quoted "start", toString a]
  | .finish a => list [quoted "finish", toString a]
  | .endAll => list [quoted "end", "0"]
  | .raise a => list [quoted "raise", toString a]
  | .renew a => list [quoted "renew", toString a]

def caseJson (scenario : Scenario) (index : Nat) (events : List Event) : String :=
  let all := scenario.start ++ events
  let w := run all {}
  "{ \"name\": " ++ quoted s!"{scenario.name}, interleaving {index + 1}" ++
    ", \"events\": " ++ list (all.map eventJson) ++
    ", \"stands\": " ++ list ([0, 1].map fun a => toString (stands w a)) ++ " }"

def cases : List String :=
  scenarios.flatMap fun scenario =>
    (interleavings 8 scenario.actors).zipIdx.map fun (events, index) =>
      caseJson scenario index events

end Endings

def main : IO Unit :=
  IO.println ("[\n  " ++ ",\n  ".intercalate Endings.cases ++ "\n]")
