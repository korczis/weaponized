/-
  When what a program wrote of a medium becomes an image of a case.

  `judge` and `taken` are the functions of those names in `crates/weapon-cases/src/taking.rs`. `taken` gets there
  whether the verification of the image read as many bytes as were asked for and found the hash that the
  acquisition told. How the words of the program were read is tested and not proved: `Seen` is what the code made of
  them. That the program tells the hash of what it read, and that two contents have two hashes, is
  assumed and proved nowhere here. The theorems say nothing about whose medium it was and whether it changed.
-/
import Weapon.Basic

namespace Weapon.Taking

inductive End where
  | whole | readErrors | cut | failed
deriving Repr, DecidableEq

/-- What was seen in the answer: that it was stopped; that it said it succeeded and ended with 0; that it told a
    hash; that the medium was as large as when it was shown; that it told of parts that it could not read. -/
structure Seen where
  stopped : Bool
  success : Bool
  hash : Bool
  size : Bool
  errors : Bool
deriving Repr, DecidableEq

def judge (s : Seen) : End :=
  if s.stopped then .cut
  else if s.success && s.hash && s.size then (if s.errors then .readErrors else .whole)
  else .failed

/-- Whether a case takes it, when the verification found in it what was read, or did not. -/
def taken (e : End) (verified : Bool) : Bool :=
  (e == .whole || e == .readErrors) && verified

/-- Nothing that was cut short or failed becomes an image, whatever its verification says: the program leaves a file
    behind that can look like one. -/
theorem no_cut_or_failed_one_is_taken (s : Seen) (v : Bool) (h : judge s = .cut ∨ judge s = .failed) :
    taken (judge s) v = false := by
  rcases h with h | h <;> simp [taken, h]

/-- What a case takes was not stopped, was said to have succeeded, has a hash, comes from a medium of the size that
    was shown, and was verified. -/
theorem what_is_taken_was_read_and_verified (s : Seen) (v : Bool) (h : taken (judge s) v = true) :
    s.stopped = false ∧ s.success = true ∧ s.hash = true ∧ s.size = true ∧ v = true := by
  rcases s with ⟨a, b, c, d, e⟩
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases v <;> simp_all [judge, taken]

/-- Parts that could not be read are never told as a whole medium. -/
theorem read_errors_are_told (s : Seen) (h : s.errors = true) : judge s ≠ .whole := by
  rcases s with ⟨a, b, c, d, e⟩
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> simp_all [judge]

end Weapon.Taking
