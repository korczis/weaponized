/-
  One request for a page, modelled after `allow` in `crates/weapon-arsenal/src/page.rs` (ADR 0033).

  A name leads to some addresses, asked for once. The request starts only when the engagement grants pages on
  its port, and every one of those addresses is permitted and none is excluded. curl is then handed the
  first of them. The model shows that the address which is asked was permitted, and that no later answer of a name
  server has a part in it. That curl connects to what `--connect-to` says, and follows no redirect, is a fact
  about curl, which `crates/weapon-arsenal/tests/page.rs` tries with the real one. Time, rate and the lengths are left
  out: `Egress.lean` holds the first two.
-/
import Weapon.Egress

namespace Weapon.Page

/-- What the engagement says of pages. -/
structure Grant where
  scope : List Range
  excluded : List Range
  /-- The ports that may be probed. -/
  ports : List Nat
  /-- Those where a page may be asked for. Nothing where the client did not agree to it. -/
  pages : Option (List Nat)

def inSome (ranges : List Range) (x : Nat) : Bool := ranges.any fun r => decide (r.1 ≤ x) && decide (x ≤ r.2)

def granted (g : Grant) (port : Nat) : Bool :=
  (g.pages.getD []).contains port && g.ports.contains port

/-- The address that is asked, when the request starts. `named` is what the name server said, once. -/
def asked (g : Grant) (port : Nat) (named : List Nat) : Option Nat :=
  if granted g port && named.all (fun x => inSome g.scope x && !inSome g.excluded x) then named.head? else none

theorem asked_is_one_of_them (g : Grant) (port : Nat) (named : List Nat) (x : Nat)
    (h : asked g port named = some x) : x ∈ named := by
  unfold asked at h
  split at h
  · exact List.mem_of_mem_head? h
  · simp at h

/-- The address that is asked was permitted, and it is no excluded one. -/
theorem asked_was_permitted (g : Grant) (port : Nat) (named : List Nat) (x : Nat)
    (h : asked g port named = some x) : inSome g.scope x = true ∧ inSome g.excluded x = false := by
  have member := asked_is_one_of_them g port named x h
  unfold asked at h
  split at h
  next ok =>
    simp only [Bool.and_eq_true, List.all_eq_true] at ok
    have both := ok.2 x member
    simpa using both
  next => simp at h

/-- One address of the host outside what was permitted stops the whole request, wherever it stands. -/
theorem one_stranger_stops_it (g : Grant) (port : Nat) (named : List Nat) (x : Nat) (member : x ∈ named)
    (out : inSome g.scope x = false ∨ inSome g.excluded x = true) : asked g port named = none := by
  unfold asked
  split
  next ok =>
    simp only [Bool.and_eq_true, List.all_eq_true] at ok
    have both := ok.2 x member
    rcases out with out | out <;> simp [out] at both
  next => rfl

/-- Without a grant of its own no page is asked for, whatever may be scanned. -/
theorem scanning_grants_no_page (g : Grant) (port : Nat) (named : List Nat) (none_ : g.pages = none) :
    asked g port named = none := by
  simp [asked, granted, none_]

/-- The grant for pages opens no port that the engagement leaves out. -/
theorem a_page_needs_its_port_as_well (g : Grant) (port : Nat) (named : List Nat)
    (out : g.ports.contains port = false) : asked g port named = none := by
  have no : granted g port = false := by simp only [granted, out, Bool.and_false]
  simp [asked, no]

end Weapon.Page
