/-
  Some echo requests to one address, modelled after `allow` in `crates/weapon-arsenal/src/ping.rs` (ADR 0034).

  They start only when the engagement grants ICMP and the address is permitted, not excluded and no address that stands
  for many machines. Then at most `most` of them are sent, a second or more apart. The model counts what a ping
  that keeps to `-c` and `-i` sends; that the real one keeps to them is a fact about ping. Which addresses stand for
  many machines is taken from the code for multicast and the reserved ones; the ends of a network are given to the model as
  a list, because whoever is far away does not know the mask. Time and the end of the engagement are in `Egress.lean`.
-/
import Weapon.Page

namespace Weapon.Ping

/-- The most requests of one run. -/
def most : Nat := 10

/-- 224.0.0.0: from here on no address is that of one machine. -/
def firstMulticast : Nat := 224 * 2 ^ 24

/-- 1.0.0.0: below it no address is that of a machine. -/
def firstMachine : Nat := 2 ^ 24

structure Grant where
  scope : List Range
  excluded : List Range
  /-- Whether the client agreed to ICMP. -/
  icmp : Bool
  /-- The first and the last address of each network. -/
  ends : List Nat

structure Asked where
  address : Nat
  count : Nat
  /-- Seconds between two requests. -/
  interval : Nat

def single (g : Grant) (x : Nat) : Bool :=
  decide (firstMachine ≤ x) && decide (x < firstMulticast) && !g.ends.contains x

def starts (g : Grant) (a : Asked) : Bool :=
  g.icmp && Page.inSome g.scope a.address && !Page.inSome g.excluded a.address && single g a.address &&
    decide (1 ≤ a.count) && decide (a.count ≤ most) && decide (1 ≤ a.interval)

/-- How many requests were sent when `seconds` are over, the first at the start. With nothing between them all are. -/
def sent (a : Asked) (seconds : Nat) : Nat :=
  if a.interval = 0 then a.count else min a.count (seconds / a.interval + 1)

/-- The second in which the last one is sent. -/
def last (a : Asked) : Nat := (a.count - 1) * a.interval

/-- Without the grant of its own nothing is sent, whatever may be scanned. -/
theorem scanning_grants_no_echo (g : Grant) (a : Asked) (no : g.icmp = false) : starts g a = false := by
  simp [starts, no]

/-- The address was permitted, and it is no excluded one. -/
theorem asked_was_permitted (g : Grant) (a : Asked) (h : starts g a = true) :
    Page.inSome g.scope a.address = true ∧ Page.inSome g.excluded a.address = false := by
  simp only [starts, Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.1.1.2, h.1.1.1.1.2⟩

/-- No request goes to a multicast address, to the address of everybody or to an end of a network, also where
the engagement holds it. -/
theorem one_machine_is_asked (g : Grant) (a : Asked) (h : starts g a = true) :
    a.address < firstMulticast ∧ a.address ∉ g.ends := by
  simp only [starts, single, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true', List.contains_eq_mem,
    decide_eq_false_iff_not] at h
  exact ⟨h.1.1.1.2.1.2, h.1.1.1.2.2⟩

/-- A run never sends more than that. -/
theorem few_are_sent (g : Grant) (a : Asked) (seconds : Nat) (h : starts g a = true) : sent a seconds ≤ most := by
  simp only [starts, Bool.and_eq_true, decide_eq_true_eq] at h
  have least := Nat.min_le_left a.count (seconds / a.interval + 1)
  unfold sent
  split <;> omega

/-- And never more than one for each second that began, so it is no flood. -/
theorem one_a_second_at_most (g : Grant) (a : Asked) (seconds : Nat) (h : starts g a = true) :
    sent a seconds ≤ seconds + 1 := by
  simp only [starts, Bool.and_eq_true, decide_eq_true_eq] at h
  have quotient : seconds / a.interval ≤ seconds := Nat.div_le_self _ _
  have least := Nat.min_le_right a.count (seconds / a.interval + 1)
  unfold sent
  split <;> omega

/-- All of them are sent by then, so that the code permits no more time than they need. -/
theorem all_are_sent_by_the_last (g : Grant) (a : Asked) (h : starts g a = true) : sent a (last a) = a.count := by
  simp only [starts, Bool.and_eq_true, decide_eq_true_eq] at h
  have whole : (a.count - 1) * a.interval / a.interval = a.count - 1 := Nat.mul_div_cancel _ h.2
  unfold sent last
  rw [whole]
  split <;> omega

end Weapon.Ping
