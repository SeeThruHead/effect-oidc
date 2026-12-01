namespace Held

structure Slot where
  id : Nat
  asOf : Nat
  taken : Bool := false
  dropped : Bool := false
  taker : Nat := 0
  started : Bool := false
deriving Repr, DecidableEq

abbrev Taker := Nat

structure Look where
  id : Nat
  times : Nat
deriving Repr, DecidableEq

structure World where
  times : Nat := 0
  began : Nat := 0
  next : Nat := 0
  slot : Option Slot := none
  looked : Taker → Option Look := fun _ => none
  won : List Nat := []
  session : Taker → Option Nat := fun _ => none

inductive Event where
  | start
  | hold
  | look (taker : Taker)
  | take (taker : Taker)
  | confirm (taker : Taker)
  | drop
  | endAll
deriving Repr, DecidableEq

def put {α : Type} (f : Taker → Option α) (taker : Taker) (value : Option α) : Taker → Option α :=
  fun other => if other = taker then value else f other

def mayTake (s : Slot) (l : Look) : Bool := s.id == l.id && !s.taken && !s.dropped && decide (l.times ≤ s.asOf)

def mayStart (s : Slot) (l : Look) (t : Taker) : Bool :=
  s.id == l.id && s.taken && s.taker == t && !s.dropped

def step (w : World) : Event → World
  | .start => { w with began := w.times }
  | .hold => { w with slot := some { id := w.next, asOf := w.began }, next := w.next + 1 }
  | .look t => { w with looked := put w.looked t (w.slot.map fun s => ⟨s.id, w.times⟩) }
  | .take t =>
    match w.slot, w.looked t with
    | some s, some l =>
      if mayTake s l then
        { w with
          slot := some { s with taken := true, taker := t }
          won := s.id :: w.won }
      else w
    | _, _ => w
  | .confirm t =>
    match w.slot, w.looked t with
    | some s, some l =>
      if mayStart s l t then
        { w with
          slot := some { s with started := true }
          session := put w.session t (some s.asOf) }
      else w
    | _, _ => w
  | .drop =>
    match w.slot with
    | none => w
    | some s =>
      { w with
        slot := some { s with dropped := true }
        session := if s.started then put w.session s.taker none else w.session }
  | .endAll => { w with times := w.times + 1 }

def run (events : List Event) (w : World) : World := events.foldl step w

def stands (w : World) (t : Taker) : Bool :=
  match w.session t with
  | none => false
  | some n => n == w.times

structure Sound (w : World) : Prop where
  once : w.won.Nodup
  older : ∀ i ∈ w.won, i < w.next
  fresh : ∀ s, w.slot = some s → s.id < w.next ∧ (s.taken = false → s.id ∉ w.won)

theorem begins_sound : Sound {} := by
  constructor <;> simp

theorem step_sound (w : World) (e : Event) (h : Sound w) : Sound (step w e) := by
  have once := h.once
  have older := h.older
  have fresh := h.fresh
  cases e with
  | start => exact ⟨once, older, fresh⟩
  | hold =>
    refine ⟨once, ?_, ?_⟩
    · intro i hi
      have := older i hi
      simp only [step]
      omega
    · intro s hs
      simp only [step, Option.some.injEq] at hs
      subst hs
      refine ⟨by simp [step], ?_⟩
      intro _ member
      have := older _ member
      simp at this
  | look t => exact ⟨once, older, fresh⟩
  | take t =>
    simp only [step]
    split
    · rename_i s l hs hl
      split
      · rename_i may
        have known := fresh s hs
        have untaken : s.taken = false := by
          simp [mayTake] at may
          exact may.1.1.2
        have absent := known.2 untaken
        refine ⟨?_, ?_, ?_⟩
        · exact List.nodup_cons.mpr ⟨absent, once⟩
        · intro i hi
          simp at hi
          cases hi with
          | inl same => subst same; exact known.1
          | inr rest => exact older i rest
        · intro other ho
          simp at ho
          subst ho
          exact ⟨known.1, by simp⟩
      · exact h
    · exact h
  | confirm t =>
    simp only [step]
    split
    · rename_i s l hs hl
      split
      · refine ⟨once, older, ?_⟩
        intro other ho
        simp at ho
        subst ho
        exact fresh s hs
      · exact h
    · exact h
  | drop =>
    simp only [step]
    split
    · exact h
    · rename_i s hs
      refine ⟨once, older, ?_⟩
      intro other ho
      simp at ho
      subst ho
      exact fresh s hs
  | endAll => exact ⟨once, older, fresh⟩

theorem run_sound (events : List Event) (w : World) (h : Sound w) : Sound (run events w) := by
  induction events generalizing w with
  | nil => exact h
  | cons e rest ih => exact ih (step w e) (step_sound w e h)

theorem each_is_taken_at_most_once (events : List Event) : (run events {}).won.Nodup :=
  (run_sound events {} begins_sound).once

def Over (w : World) : Prop := ∀ s, w.slot = some s → s.dropped = true

def NoMore (w later : World) : Prop :=
  ∀ t, later.session t = w.session t ∨ later.session t = none

theorem over_stays (w : World) (e : Event) (other : e ≠ .hold) (h : Over w) :
    Over (step w e) ∧ (step w e).won = w.won ∧ NoMore w (step w e) := by
  cases e with
  | start => exact ⟨h, rfl, fun t => Or.inl rfl⟩
  | hold => exact absurd rfl other
  | look t => exact ⟨h, rfl, fun t => Or.inl rfl⟩
  | endAll => exact ⟨h, rfl, fun t => Or.inl rfl⟩
  | take t =>
    simp only [step]
    split
    · rename_i s l hs hl
      have gone := h s hs
      simp [mayTake, gone]
      exact ⟨h, fun t => Or.inl rfl⟩
    · exact ⟨h, rfl, fun t => Or.inl rfl⟩
  | confirm t =>
    simp only [step]
    split
    · rename_i s l hs hl
      have gone := h s hs
      simp [mayStart, gone]
      exact ⟨h, fun t => Or.inl rfl⟩
    · exact ⟨h, rfl, fun t => Or.inl rfl⟩
  | drop =>
    simp only [step]
    split
    · exact ⟨h, rfl, fun t => Or.inl rfl⟩
    · rename_i s hs
      refine ⟨?_, rfl, ?_⟩
      · intro other ho
        simp at ho
        subst ho
        rfl
      · intro t
        by_cases started : s.started = true
        · by_cases same : t = s.taker
          · right; simp [started, put, same]
          · left; simp [started, put, same]
        · left; simp [started]

theorem over_run (events : List Event) (w : World) (other : ∀ e ∈ events, e ≠ .hold) (h : Over w) :
    (run events w).won = w.won ∧ NoMore w (run events w) := by
  induction events generalizing w with
  | nil => exact ⟨rfl, fun t => Or.inl rfl⟩
  | cons e rest ih =>
    have kept := over_stays w e (other e List.mem_cons_self) h
    have later := ih (step w e) (fun each member => other each (List.mem_cons_of_mem e member)) kept.1
    refine ⟨?_, ?_⟩
    · have := later.1
      simp only [run, List.foldl_cons] at this ⊢
      rw [this, kept.2.1]
    · intro t
      have := later.2 t
      simp only [run, List.foldl_cons] at this ⊢
      cases this with
      | inr none => exact Or.inr none
      | inl same =>
        cases kept.2.2 t with
        | inl before => left; rw [same, before]
        | inr none => right; rw [same, none]

theorem drop_is_over (w : World) : Over (step w .drop) := by
  intro s hs
  simp only [step] at hs
  split at hs
  · rename_i none
    rw [none] at hs
    simp at hs
  · simp at hs
    subst hs
    rfl

theorem a_sign_out_drops_it (w : World) (after : List Event) (other : ∀ e ∈ after, e ≠ .hold) :
    (run after (step w .drop)).won = (step w .drop).won ∧
      NoMore (step w .drop) (run after (step w .drop)) :=
  over_run after (step w .drop) other (drop_is_over w)

theorem a_sign_out_ends_what_it_started (w : World) (s : Slot) (h : w.slot = some s)
    (started : s.started = true) : (step w .drop).session s.taker = none := by
  simp [step, h, started, put]

theorem only_what_was_looked_at_is_taken (w : World) (t : Taker)
    (h : (step w (.take t)).won ≠ w.won) :
    ∃ s l, w.slot = some s ∧ w.looked t = some l ∧ s.id = l.id := by
  simp only [step] at h
  split at h
  · rename_i s l hs hl
    split at h
    · rename_i may
      refine ⟨s, l, hs, hl, ?_⟩
      simp [mayTake] at may
      exact may.1.1.1
    · exact absurd rfl h
  · exact absurd rfl h

structure Below (w : World) : Prop where
  began : w.began ≤ w.times
  slot : ∀ s, w.slot = some s → s.asOf ≤ w.times
  session : ∀ t n, w.session t = some n → n ≤ w.times

structure Old (bound : Nat) (w : World) : Prop where
  past : bound < w.times
  began : w.began ≤ bound
  slot : ∀ s, w.slot = some s → s.asOf ≤ bound
  session : ∀ t n, w.session t = some n → n ≤ bound

theorem begins_below : Below {} := by
  constructor <;> simp

theorem cleared (f : Taker → Option Nat) (started : Bool) (taker t : Taker) (n : Nat)
    (h : (if started = true then put f taker none else f) t = some n) : f t = some n := by
  cases started with
  | false => simpa using h
  | true =>
    simp only [ite_true, put] at h
    split at h
    · simp at h
    · exact h

theorem step_below (w : World) (e : Event) (h : Below w) : Below (step w e) := by
  have began := h.began
  have slot := h.slot
  have session := h.session
  cases e with
  | start => exact ⟨by simp [step], slot, session⟩
  | hold =>
    refine ⟨began, ?_, session⟩
    intro s hs
    simp only [step, Option.some.injEq] at hs
    subst hs
    exact began
  | look t => exact ⟨began, slot, session⟩
  | take t =>
    simp only [step]
    split
    · rename_i s l hs hl
      split
      · refine ⟨began, ?_, session⟩
        intro other ho
        simp at ho
        subst ho
        exact slot s hs
      · exact h
    · exact h
  | confirm t =>
    simp only [step]
    split
    · rename_i s l hs hl
      split
      · refine ⟨began, ?_, ?_⟩
        · intro other ho
          simp at ho
          subst ho
          exact slot s hs
        · intro other n hn
          simp only [put] at hn
          split at hn
          · simp at hn
            subst hn
            exact slot s hs
          · exact session other n hn
      · exact h
    · exact h
  | drop =>
    simp only [step]
    split
    · exact h
    · rename_i s hs
      refine ⟨began, ?_, ?_⟩
      · intro other ho
        simp at ho
        subst ho
        exact slot s hs
      · intro t n hn
        exact session t n (cleared w.session s.started s.taker t n hn)
  | endAll =>
    refine ⟨?_, ?_, ?_⟩
    · simp only [step]; omega
    · intro s hs
      have := slot s hs
      simp only [step]
      omega
    · intro t n hn
      have := session t n hn
      simp only [step]
      omega

theorem run_below (events : List Event) (w : World) (h : Below w) : Below (run events w) := by
  induction events generalizing w with
  | nil => exact h
  | cons e rest ih => exact ih (step w e) (step_below w e h)

theorem step_old (bound : Nat) (w : World) (e : Event) (other : e ≠ .start) (h : Old bound w) :
    Old bound (step w e) := by
  have past := h.past
  have began := h.began
  have slot := h.slot
  have session := h.session
  cases e with
  | start => exact absurd rfl other
  | hold =>
    refine ⟨past, began, ?_, session⟩
    intro s hs
    simp only [step, Option.some.injEq] at hs
    subst hs
    exact began
  | look t => exact ⟨past, began, slot, session⟩
  | take t =>
    simp only [step]
    split
    · rename_i s l hs hl
      split
      · refine ⟨past, began, ?_, session⟩
        intro each ho
        simp at ho
        subst ho
        exact slot s hs
      · exact h
    · exact h
  | confirm t =>
    simp only [step]
    split
    · rename_i s l hs hl
      split
      · refine ⟨past, began, ?_, ?_⟩
        · intro each ho
          simp at ho
          subst ho
          exact slot s hs
        · intro each n hn
          simp only [put] at hn
          split at hn
          · simp at hn
            subst hn
            exact slot s hs
          · exact session each n hn
      · exact h
    · exact h
  | drop =>
    simp only [step]
    split
    · exact h
    · rename_i s hs
      refine ⟨past, began, ?_, ?_⟩
      · intro each ho
        simp at ho
        subst ho
        exact slot s hs
      · intro t n hn
        exact session t n (cleared w.session s.started s.taker t n hn)
  | endAll =>
    refine ⟨?_, began, slot, session⟩
    simp only [step]
    omega

theorem run_old (bound : Nat) (events : List Event) (w : World) (other : ∀ e ∈ events, e ≠ .start)
    (h : Old bound w) : Old bound (run events w) := by
  induction events generalizing w with
  | nil => exact h
  | cons e rest ih =>
    exact ih (step w e) (fun each member => other each (List.mem_cons_of_mem e member))
      (step_old bound w e (other e List.mem_cons_self) h)

theorem nothing_held_before_an_ending_stands_after_it (t : Taker) (before after : List Event)
    (other : ∀ e ∈ after, e ≠ .start) :
    stands (run after (step (run before {}) .endAll)) t = false := by
  have below := run_below before {} begins_below
  have old : Old (run before {}).times (step (run before {}) .endAll) :=
    ⟨by simp [step], below.began, below.slot, below.session⟩
  have last := run_old _ after _ other old
  unfold stands
  split
  · rfl
  · rename_i n hn
    have := last.session t n hn
    have := last.past
    simp
    omega

structure Scenario where
  name : String
  start : List Event
  actors : List (List Event)

def scenarios : List Scenario :=
  [ ⟨"taking and signing out", [.start, .hold], [[.look 0, .take 0, .confirm 0], [.drop]]⟩
  , ⟨"taking and an ending", [.start, .hold], [[.look 0, .take 0, .confirm 0], [.endAll]]⟩
  , ⟨"taking and a newer sign-in", [.start, .hold], [[.look 0, .take 0, .confirm 0], [.start, .hold]]⟩
  , ⟨"taking twice", [.start, .hold], [[.look 0, .take 0, .confirm 0], [.look 1, .take 1, .confirm 1]]⟩
  , ⟨"holding, taking and an ending", [.start], [[.hold], [.look 0, .take 0, .confirm 0], [.endAll]]⟩
  , ⟨"taking twice and an ending", [.start, .hold],
      [[.look 0, .take 0, .confirm 0], [.look 1, .take 1, .confirm 1], [.endAll]]⟩ ]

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
  | .start => list [quoted "start", "0"]
  | .hold => list [quoted "hold", "0"]
  | .look t => list [quoted "look", toString t]
  | .take t => list [quoted "take", toString t]
  | .confirm t => list [quoted "confirm", toString t]
  | .drop => list [quoted "drop", "0"]
  | .endAll => list [quoted "end", "0"]

def caseJson (scenario : Scenario) (index : Nat) (events : List Event) : String :=
  let all := scenario.start ++ events
  let w := run all {}
  "{ \"name\": " ++ quoted s!"{scenario.name}, interleaving {index + 1}" ++
    ", \"events\": " ++ list (all.map eventJson) ++
    ", \"stands\": " ++ list ([0, 1].map fun t => toString (stands w t)) ++ " }"

def cases : List String :=
  scenarios.flatMap fun scenario =>
    (interleavings 8 scenario.actors).zipIdx.map fun (events, index) =>
      caseJson scenario index events

end Held

def main : IO Unit :=
  IO.println ("[\n  " ++ ",\n  ".intercalate Held.cases ++ "\n]")
