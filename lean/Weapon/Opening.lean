/-
  When the content of an encrypted file is kept.

  `judge` is the function of that name in `crates/weapon-cases/src/encrypted.rs`. Only `opened` leads to a file with a
  name, in `crates/weapon-core/src/opening.rs`, and the answer there says whether the format can tell a change. That
  a program says the truth about the check of its format is assumed. The theorems say nothing about whether the key
  may be used.
-/
import Weapon.Basic

namespace Weapon.Opening

inductive State where
  | opened | wrongKey | changed | unreadable | notEncrypted | publicKey
deriving Repr, DecidableEq

/-- What was seen in the answer: that the format can tell a change; that the program ended with 0; that it said the
    key opened the file; that the content is the one that was encrypted; that it is another one; that the key is
    wrong; that a private key is needed; that nothing is encrypted. -/
structure Seen where
  tells : Bool
  ended : Bool
  opened : Bool
  intact : Bool
  changed : Bool
  wrong : Bool
  isPublic : Bool
  plain : Bool
deriving Repr, DecidableEq

def judge (s : Seen) : State :=
  if s.changed then .changed
  else if s.wrong then .wrongKey
  else if s.ended && s.opened && (s.intact || !s.tells) then .opened
  else if s.opened then .unreadable
  else if s.isPublic then .publicKey
  else if s.plain then .notEncrypted
  else .unreadable

/-- What is kept was opened to its end without a fault, and the format said that it is unchanged or can say nothing. -/
theorem what_is_kept_is_unchanged_or_cannot_tell (s : Seen) (h : judge s = .opened) :
    s.ended = true ∧ s.opened = true ∧ s.changed = false ∧ s.wrong = false ∧ (s.intact = true ∨ s.tells = false) := by
  rcases s with ⟨a, b, c, d, e, f, g, i⟩
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases f <;> cases g <;> cases i <;>
    simp_all [judge]

/-- Of a format that tells a change, nothing is kept until it said that there was none. -/
theorem without_the_check_nothing_is_kept (s : Seen) (t : s.tells = true) (i : s.intact = false) :
    judge s ≠ .opened := by
  intro h
  have all := (what_is_kept_is_unchanged_or_cannot_tell s h).2.2.2.2
  simp [t, i] at all

/-- A key that does not open the file leaves nothing. -/
theorem a_wrong_key_opens_nothing (s : Seen) (h : s.wrong = true) : judge s ≠ .opened := by
  intro o
  have all := (what_is_kept_is_unchanged_or_cannot_tell s o).2.2.2.1
  simp [h] at all

end Weapon.Opening
