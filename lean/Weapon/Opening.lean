/-
  When the content of an encrypted file is kept.

  `judge` is the function of that name in `crates/weapon-cases/src/encrypted.rs`. Only `opened` leads to a file with a
  name, in `crates/weapon-core/src/opening.rs`, and the answer there says whether the format can tell a change. That
  a program says the truth about the check of its format is assumed. So is that its words were read right: `Seen` is what
  the code made of them, and the reading itself is tested and not proved. The theorems say nothing about whether the key
  may be used.
-/
import Weapon.Basic

namespace Weapon.Opening

inductive State where
  | opened | wrongKey | changed | unreadable | notEncrypted | publicKey | several
deriving Repr, DecidableEq

/-- What was seen in the answer: that the program said more than was read of it; that it found a second message; that the format can tell a change; that the program ended with 0; that it said the
    key opened the file; that the content is the one that was encrypted; that it is another one; that a key did not
    fit; that a private key is needed; that nothing is encrypted. -/
structure Seen where
  cut : Bool
  several : Bool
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
  if s.cut then .unreadable
  else if s.several then .several
  else if s.changed then .changed
  else if s.ended && s.opened && (s.intact || !s.tells) then .opened
  else if s.opened then .unreadable
  else if s.wrong then .wrongKey
  else if s.isPublic then .publicKey
  else if s.plain then .notEncrypted
  else .unreadable

/-- What is kept was opened to its end without a fault, and the format said that it is unchanged or can say nothing. -/
theorem what_is_kept_is_unchanged_or_cannot_tell (s : Seen) (h : judge s = .opened) :
    s.ended = true ∧ s.opened = true ∧ s.changed = false ∧ s.several = false ∧ (s.intact = true ∨ s.tells = false) := by
  rcases s with ⟨z, y, a, b, c, d, e, f, g, i⟩
  cases z <;> cases y <;> cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases f <;> cases g <;> cases i <;>
    simp_all [judge]

/-- Of a format that tells a change, nothing is kept until it said that there was none. -/
theorem without_the_check_nothing_is_kept (s : Seen) (t : s.tells = true) (i : s.intact = false) :
    judge s ≠ .opened := by
  intro h
  have all := (what_is_kept_is_unchanged_or_cannot_tell s h).2.2.2.2
  simp [t, i] at all

/-- What the program did not say is no finding when not all of its words were read: neither that nothing is encrypted
    nor anything else is told then. -/
theorem words_that_were_cut_say_nothing (s : Seen) (h : s.cut = true) : judge s = .unreadable := by
  simp [judge, h]

/-- A key that does not open the file leaves nothing. -/
theorem a_key_that_did_not_open_it_leaves_nothing (s : Seen) (h : s.opened = false) : judge s ≠ .opened := by
  intro o
  have all := (what_is_kept_is_unchanged_or_cannot_tell s o).2.1
  simp [h] at all

/-- A message may open with each of several keys, and then the program also tells of one that did not fit. -/
theorem a_key_that_opened_it_is_not_called_wrong (s : Seen) (h : s.opened = true) : judge s ≠ .wrongKey := by
  unfold judge
  simp only [h]
  repeat' split
  all_goals simp_all

/-- Of a file with two messages nothing is kept, whatever became of the first. -/
theorem of_several_messages_nothing_is_kept (s : Seen) (h : s.several = true) : judge s ≠ .opened := by
  intro o
  have all := (what_is_kept_is_unchanged_or_cannot_tell s o).2.2.2.1
  simp [h] at all

end Weapon.Opening
