namespace Races

structure Grant where
  active : Bool := true
  redeemed : Bool := false
  generation : Nat := 0
  version : Nat := 0
deriving Repr, DecidableEq

inductive Request where
  | redeem
  | rotate (presented : Nat)
  | revoke
deriving Repr, DecidableEq

inductive Outcome where
  | redeemed
  | replayed
  | rotated (generation : Nat)
  | reused
  | revoked
  | refused
deriving Repr, DecidableEq

structure Verdict where
  outcome : Outcome
  next : Grant

def decide (request : Request) (g : Grant) : Verdict :=
  match request with
  | .revoke => ⟨.revoked, { g with active := false }⟩
  | .redeem =>
    if !g.active then ⟨.refused, g⟩
    else if g.redeemed then ⟨.replayed, { g with active := false }⟩
    else ⟨.redeemed, { g with redeemed := true }⟩
  | .rotate presented =>
    if !g.active then ⟨.refused, g⟩
    else if presented ≠ g.generation then ⟨.reused, { g with active := false }⟩
    else ⟨.rotated presented, { g with generation := g.generation + 1 }⟩

abbrev Actor := Nat

structure Entry where
  actor : Actor
  outcome : Outcome
deriving Repr, DecidableEq

structure World where
  grant : Grant := {}
  seen : Actor → Option Grant := fun _ => none
  log : List Entry := []

inductive Event where
  | read (actor : Actor)
  | commit (actor : Actor) (request : Request)
deriving Repr, DecidableEq

def put (seen : Actor → Option Grant) (actor : Actor) (value : Option Grant) : Actor → Option Grant :=
  fun other => if other = actor then value else seen other

def step (w : World) : Event → World
  | .read actor => { w with seen := put w.seen actor (some w.grant) }
  | .commit actor request =>
    match w.seen actor with
    | none => w
    | some snapshot =>
      if snapshot.version = w.grant.version then
        let verdict := decide request snapshot
        { grant := { verdict.next with version := w.grant.version + 1 }
          seen := put w.seen actor none
          log := ⟨actor, verdict.outcome⟩ :: w.log }
      else { w with seen := put w.seen actor none }

def run (events : List Event) (w : World) : World := events.foldl step w

def count (p : Outcome → Bool) (log : List Entry) : Nat := (log.filter fun entry => p entry.outcome).length

def isRedeemed (o : Outcome) : Bool := o == .redeemed

def isRotation (n : Nat) (o : Outcome) : Bool := o == .rotated n

structure Sound (w : World) : Prop where
  snapshots : ∀ actor g, w.seen actor = some g →
    g.version ≤ w.grant.version ∧ (g.version = w.grant.version → g = w.grant)
  redemptions : count isRedeemed w.log ≤ if w.grant.redeemed then 1 else 0
  rotations : ∀ n, count (isRotation n) w.log ≤ if n < w.grant.generation then 1 else 0

theorem begins_sound (g : Grant) : Sound { grant := g } := by
  constructor
  · intro actor snapshot h; simp at h
  · simp [count]
  · intro n; simp [count]

theorem count_cons (p : Outcome → Bool) (entry : Entry) (log : List Entry) :
    count p (entry :: log) = (if p entry.outcome then 1 else 0) + count p log := by
  unfold count
  by_cases h : p entry.outcome <;> simp [h] <;> omega

theorem read_sound (w : World) (actor : Actor) (h : Sound w) : Sound (step w (.read actor)) := by
  constructor
  · intro other g seen
    simp only [step, put] at seen ⊢
    by_cases same : other = actor
    · simp [same] at seen; subst seen; simp
    · simp [same] at seen; exact h.snapshots other g seen
  · exact h.redemptions
  · exact h.rotations

theorem lost_sound (w : World) (actor : Actor) (h : Sound w) :
    Sound { w with seen := put w.seen actor none } := by
  constructor
  · intro other g seen
    simp only [put] at seen
    by_cases same : other = actor
    · simp [same] at seen
    · simp [same] at seen; exact h.snapshots other g seen
  · exact h.redemptions
  · exact h.rotations

theorem won_sound (w : World) (actor : Actor) (request : Request) (h : Sound w) :
    Sound
      { grant := { (decide request w.grant).next with version := w.grant.version + 1 }
        seen := put w.seen actor none
        log := ⟨actor, (decide request w.grant).outcome⟩ :: w.log } := by
  have redemptions := h.redemptions
  constructor
  · intro other g seen
    simp only [put] at seen
    by_cases same : other = actor
    · simp [same] at seen
    · simp [same] at seen
      have older := (h.snapshots other g seen).1
      refine ⟨by simp; omega, ?_⟩
      intro equal
      simp at equal
      omega
  · simp only [count_cons]
    cases request with
    | revoke => by_cases redeemed : w.grant.redeemed <;> simp_all [decide, isRedeemed]
    | redeem =>
      by_cases active : w.grant.active <;> by_cases redeemed : w.grant.redeemed <;>
        simp_all [decide, isRedeemed]
    | rotate presented =>
      by_cases active : w.grant.active <;> by_cases current : presented = w.grant.generation <;>
        simp_all [decide, isRedeemed]
  · intro n
    have rotations := h.rotations n
    simp only [count_cons]
    cases request with
    | revoke => by_cases earlier : n < w.grant.generation <;> simp_all [decide, isRotation]
    | redeem =>
      by_cases active : w.grant.active <;> by_cases redeemed : w.grant.redeemed <;>
        simp_all [decide, isRotation]
    | rotate presented =>
      by_cases active : w.grant.active
      · by_cases current : presented = w.grant.generation
        · subst current
          by_cases this : w.grant.generation = n
          · subst this
            simp [decide, active, isRotation] at rotations ⊢
            omega
          · simp [decide, active, isRotation, this] at rotations ⊢
            by_cases earlier : n < w.grant.generation
            · have : n < w.grant.generation + 1 := by omega
              simp_all
            · have : ¬ n < w.grant.generation + 1 := by omega
              simp_all
        · simp_all [decide, isRotation]
      · simp_all [decide, isRotation]

theorem step_sound (w : World) (event : Event) (h : Sound w) : Sound (step w event) := by
  cases event with
  | read actor => exact read_sound w actor h
  | commit actor request =>
    simp only [step]
    cases snapshot : w.seen actor with
    | none => exact h
    | some g =>
      by_cases current : g.version = w.grant.version
      · have same := (h.snapshots actor g snapshot).2 current
        subst same
        simpa using won_sound w actor request h
      · simpa [current] using lost_sound w actor h

theorem run_sound (events : List Event) (w : World) (h : Sound w) : Sound (run events w) := by
  induction events generalizing w with
  | nil => exact h
  | cons event rest ih => exact ih (step w event) (step_sound w event h)

theorem a_code_is_redeemed_at_most_once (events : List Event) (g : Grant) :
    count isRedeemed (run events { grant := g }).log ≤ 1 := by
  have sound := (run_sound events { grant := g } (begins_sound g)).redemptions
  split at sound <;> omega

theorem a_refresh_token_is_rotated_at_most_once (events : List Event) (g : Grant) (n : Nat) :
    count (isRotation n) (run events { grant := g }).log ≤ 1 := by
  have sound := (run_sound events { grant := g } (begins_sound g)).rotations n
  split at sound <;> omega

theorem a_decision_never_revives (request : Request) (g : Grant) (h : g.active = false) :
    (decide request g).next.active = false := by
  cases request <;> simp [decide, h]

theorem a_revoked_grant_issues_nothing (request : Request) (g : Grant) (h : g.active = false) :
    (decide request g).outcome = .refused ∨ (decide request g).outcome = .revoked := by
  cases request <;> simp [decide, h]

theorem step_never_revives (w : World) (event : Event) (sound : Sound w) (h : w.grant.active = false) :
    (step w event).grant.active = false := by
  cases event with
  | read actor => exact h
  | commit actor request =>
    simp only [step]
    cases snapshot : w.seen actor with
    | none => exact h
    | some g =>
      by_cases current : g.version = w.grant.version
      · have same := (sound.snapshots actor g snapshot).2 current
        subst same
        simpa using a_decision_never_revives request w.grant h
      · simpa [current] using h

theorem a_revoked_grant_stays_revoked (events : List Event) (w : World) (sound : Sound w)
    (h : w.grant.active = false) : (run events w).grant.active = false := by
  induction events generalizing w with
  | nil => exact h
  | cons event rest ih =>
    exact ih (step w event) (step_sound w event sound) (step_never_revives w event sound h)

structure Scenario where
  name : String
  start : Grant
  requests : List Request

def scenarios : List Scenario :=
  [ ⟨"two redemptions", {}, [.redeem, .redeem]⟩
  , ⟨"three redemptions", {}, [.redeem, .redeem, .redeem]⟩
  , ⟨"a redemption and a revocation", {}, [.redeem, .revoke]⟩
  , ⟨"two rotations", { redeemed := true }, [.rotate 0, .rotate 0]⟩
  , ⟨"three rotations", { redeemed := true }, [.rotate 0, .rotate 0, .rotate 0]⟩
  , ⟨"a rotation and a revocation", { redeemed := true }, [.rotate 0, .revoke]⟩
  , ⟨"a rotation and a replayed code", { redeemed := true }, [.rotate 0, .redeem]⟩ ]

def interleavings : Nat → List (List Event) → List (List Event)
  | 0, _ => [[]]
  | fuel + 1, pending =>
    let live := pending.zipIdx.filter fun (events, _) => !events.isEmpty
    if live.isEmpty then [[]]
    else live.flatMap fun (events, index) =>
      match events with
      | [] => []
      | event :: rest =>
        (interleavings fuel (pending.set index rest)).map (event :: ·)

def opening (requests : List Request) : List (List Event) :=
  requests.zipIdx.map fun (request, actor) => [.read actor, .commit actor request]

def hasAnswered (w : World) (actor : Actor) : Bool := w.log.any (·.actor == actor)

def retries (requests : List Request) (w : World) : List Event :=
  (requests.zipIdx.filter fun (_, actor) => !hasAnswered w actor).flatMap fun (request, actor) =>
    [.read actor, .commit actor request]

structure Case where
  name : String
  start : Grant
  requests : List Request
  events : List Event
  outcomes : List (Option Outcome)
  finish : Grant

def outcomeOf (w : World) (actor : Actor) : Option Outcome :=
  (w.log.find? (·.actor == actor)).map (·.outcome)

def caseFor (scenario : Scenario) (index : Nat) (first : List Event) : Case :=
  let opened := run first { grant := scenario.start }
  let events := first ++ retries scenario.requests opened
  let w := run events { grant := scenario.start }
  ⟨s!"{scenario.name}, interleaving {index + 1}", scenario.start, scenario.requests, events,
    scenario.requests.zipIdx.map fun (_, actor) => outcomeOf w actor, w.grant⟩

def cases : List Case :=
  scenarios.flatMap fun scenario =>
    (interleavings 8 (opening scenario.requests)).zipIdx.map fun (events, index) =>
      caseFor scenario index events

def quoted (s : String) : String := "\"" ++ s ++ "\""

def list (items : List String) : String := "[" ++ ", ".intercalate items ++ "]"

def requestJson : Request → String
  | .redeem => quoted "redeem"
  | .rotate _ => quoted "rotate"
  | .revoke => quoted "revoke"

def outcomeJson : Option Outcome → String
  | none => quoted "unanswered"
  | some .redeemed => quoted "Redeemed"
  | some .replayed => quoted "Replayed"
  | some (.rotated _) => quoted "Rotated"
  | some .reused => quoted "Reused"
  | some .revoked => quoted "done"
  | some .refused => quoted "Revoked"

def eventJson : Event → String
  | .read actor => list [quoted "read", toString actor]
  | .commit actor _ => list [quoted "commit", toString actor]

def grantJson (g : Grant) : String :=
  "{ \"active\": " ++ toString g.active ++ ", \"redeemed\": " ++ toString g.redeemed ++
    ", \"generation\": " ++ toString g.generation ++ " }"

def caseJson (c : Case) : String :=
  "{ \"name\": " ++ quoted c.name ++
    ", \"redeemedBefore\": " ++ toString c.start.redeemed ++
    ", \"requests\": " ++ list (c.requests.map requestJson) ++
    ", \"events\": " ++ list (c.events.map eventJson) ++
    ", \"outcomes\": " ++ list (c.outcomes.map outcomeJson) ++
    ", \"finish\": " ++ grantJson c.finish ++ " }"

end Races

def main : IO Unit :=
  IO.println ("[\n  " ++ ",\n  ".intercalate (Races.cases.map Races.caseJson) ++ "\n]")
