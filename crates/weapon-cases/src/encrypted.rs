//! What a program said when it opened an encrypted file with a key that was given to it. Nothing is started here,
//! and no key comes here.
//!
//! An OpenPGP message tells at its end whether it was changed since, and by then the program has written all of it.
//! A PDF has nothing of the kind. So the content is kept only when the format told that it is whole, or when it can
//! tell nothing and the answer says that.

use serde::{Deserialize, Serialize};

use crate::outcome::Outcome;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Opened,
    WrongKey,
    /// The configuration names it, and it was not given to this process.
    NoKey,
    Changed,
    Unreadable,
    NotEncrypted,
    /// It opens with a private key, and weapon takes none.
    PublicKey,
    /// There is more than one message in the file.
    Several,
    /// The format is not one that weapon opens.
    NotKnown,
}

/// What was seen in the answer. The judgement is modelled in `lean/Weapon/Opening.lean`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// The program said more than was read of it, so what was not found in its words may still stand there.
    pub cut: bool,
    /// It found another message behind the first.
    pub several: bool,
    /// The format can tell that its content was changed.
    pub tells: bool,
    /// The program ended with 0.
    pub ended: bool,
    /// It said that the key opened the file.
    pub opened: bool,
    /// It said that the content is the one that was encrypted.
    pub intact: bool,
    /// It said that the content is another one.
    pub changed: bool,
    pub wrong: bool,
    /// It asked for a private key.
    pub public: bool,
    /// It ended well and found nothing encrypted.
    pub plain: bool,
}

pub fn judge(seen: Seen) -> State {
    match seen {
        Seen { cut: true, .. } => State::Unreadable,
        Seen { several: true, .. } => State::Several,
        Seen { changed: true, .. } => State::Changed,
        Seen {
            ended: true,
            opened: true,
            intact,
            tells,
            ..
        } if intact || !tells => State::Opened,
        Seen { opened: true, .. } => State::Unreadable,
        // A message may open with each of several keys, and the program tells of all that did not fit.
        Seen { wrong: true, .. } => State::WrongKey,
        Seen { public: true, .. } => State::PublicKey,
        Seen { plain: true, .. } => State::NotEncrypted,
        _ => State::Unreadable,
    }
}

/// What `gpg` tells when the key does not open the session key of the message.
const WRONG: [&str; 3] = ["ERROR", "symkey_decrypt.maybe_error", "11_BAD_PASSPHRASE"];

/// What it tells of a second message in the file. It opens none of a file that has two.
const SEVERAL: [&str; 2] = ["ERROR", "decryption.early_plaintext"];

/// What `gpg` wrote to its status. Its other words are for people and change with their language.
///
/// A line is known by its first word, and a wrong key by all of its line. Any other end of a line may be a name that
/// the sender chose.
pub fn openpgp(said: &str, code: Option<i32>, cut: bool) -> Seen {
    let all = said.lines().filter_map(|l| l.strip_prefix("[GNUPG:] "));
    let all: Vec<Vec<_>> = all.map(|l| l.split(' ').collect()).collect();
    let is = |word: &str| all.iter().any(|words| words[0] == word);
    let ended = code == Some(0);
    Seen {
        cut,
        several: all.iter().any(|words| words.starts_with(&SEVERAL)),
        tells: true,
        ended,
        opened: is("DECRYPTION_OKAY"),
        intact: is("GOODMDC"),
        changed: is("BADMDC"),
        wrong: all.iter().any(|words| words[..] == WRONG),
        public: is("NO_SECKEY"),
        plain: ended && !is("BEGIN_DECRYPTION"),
    }
}

/// What `qpdf` ended with when it was asked whether it needs a password, whether it said nothing else, and what it
/// ended with when it opened the file. With 3 it has opened a file that it had to mend, and nothing of that is kept.
pub fn pdf(key: Option<i32>, silent: bool, opened: Option<i32>) -> Seen {
    Seen {
        ended: opened == Some(0),
        opened: key == Some(3),
        wrong: key == Some(0),
        plain: key == Some(2) && silent,
        ..Seen::default()
    }
}

impl State {
    pub fn outcome(self) -> Outcome {
        match self {
            Self::Opened => Outcome::Found,
            Self::WrongKey => Outcome::Denied,
            Self::Changed | Self::Unreadable => Outcome::Unreadable,
            _ => Outcome::InvalidInput,
        }
    }

    /// Why nothing was kept.
    pub fn says(self) -> &'static str {
        match self {
            Self::Opened => "The key opened it.",
            Self::WrongKey => "The key does not open it, or the beginning of the file is not as it was when it was encrypted: the program tells both the same way. Nothing was kept, and weapon tries no other key.",
            Self::NoKey => "The configuration names the key, and the variable that holds it was not set, or was empty, when weapon started. No program was started.",
            Self::Changed => "It is not as it was when it was encrypted: it was changed or cut. The program notices that only at the end, so nothing of what it wrote was kept.",
            Self::Unreadable => "The program did not open it to its end without a fault. It can be cut or damaged, or made without the check that shows a change. Nothing was kept.",
            Self::NotEncrypted => "It is not encrypted, so no key is needed for it. `working_copy` copies it.",
            Self::PublicKey => "It was encrypted for a private key, and weapon uses none. Whoever holds the key opens it and hands the content over.",
            Self::Several => "The file holds more than one message, and weapon opens only a file that holds one. Nothing was kept, also of a message that the key opens.",
            Self::NotKnown => "It starts neither as an OpenPGP message nor as a PDF, and weapon opens no other format. No program was started.",
        }
    }
}

/// The name of the content: that of the file, without the ending of OpenPGP.
pub fn name(file: &str) -> String {
    let stem = [".gpg", ".pgp", ".asc"]
        .iter()
        .find_map(|e| file.strip_suffix(e))
        .unwrap_or(file);
    let plain = crate::intake::plain(stem) && stem.len() <= 200;
    if plain { stem } else { "opened" }.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recorded from gpg 2.5.24 with files that were made for it.
    const GPG: &str = include_str!("../tests/encrypted/openpgp.txt");

    #[test]
    fn each_end_of_gpg_is_told_apart() {
        let mut heard = 0;
        for one in GPG.split("== ").skip(1) {
            let (head, said) = one.split_once('\n').unwrap();
            let (what, code) = head.split_once(' ').unwrap();
            let state = judge(openpgp(said, code.parse().ok(), false));
            let wanted = match what {
                // `named` carries the name `x_BAD_PASSPHRASE`, which its sender chose. `two-keys` opens with either of
                // two, and the other one was tried first.
                "opened" | "armored" | "ocb" | "signed" | "named" | "two-keys" => State::Opened,
                "two-messages" | "two-messages-other" => State::Several,
                "wrong" | "changed-beginning" => State::WrongKey,
                "changed" | "changed-ocb" => State::Changed,
                "cut" | "no-check" | "not-openpgp" => State::Unreadable,
                "private-key" => State::PublicKey,
                _ => State::NotEncrypted,
            };
            assert_eq!(state, wanted, "{what}");
            heard += 1;
        }
        assert_eq!(heard, 17);
        // A program that was ended by a signal, and the words without the code.
        let good = GPG.split("== ").nth(1).unwrap();
        assert_eq!(judge(openpgp(good, None, false)), State::Unreadable);
        // Words that only look like the status do not count.
        let quoted = good.replace("[GNUPG:] ", "gpg: [GNUPG:] ");
        assert_ne!(judge(openpgp(&quoted, Some(0), false)), State::Opened);
    }

    /// A message for very many people fills the status before the word that it is encrypted.
    #[test]
    fn words_that_are_not_all_there_say_nothing() {
        for one in GPG.split("== ").skip(1) {
            let (_, said) = one.split_once('\n').unwrap();
            for words in [said, "[GNUPG:] ENC_TO 0000000000000000 18 0\n"] {
                let seen = openpgp(words, Some(0), true);
                assert_eq!(judge(seen), State::Unreadable, "{one}");
            }
        }
    }

    #[test]
    fn a_pdf_opens_only_without_a_fault() {
        for (key, silent, opened, state) in [
            (Some(3), true, Some(0), State::Opened),
            (Some(3), true, Some(3), State::Unreadable),
            (Some(3), true, None, State::Unreadable),
            (Some(0), true, None, State::WrongKey),
            (Some(2), true, None, State::NotEncrypted),
            (Some(2), false, None, State::Unreadable),
            (None, true, None, State::Unreadable),
        ] {
            let seen = pdf(key, silent, opened);
            assert_eq!(judge(seen), state, "{key:?} {opened:?}");
            assert!(!seen.tells && !seen.intact);
        }
    }

    #[test]
    fn a_state_has_its_words_and_only_one_is_whole() {
        for (state, outcome) in [
            (State::Opened, Outcome::Found),
            (State::WrongKey, Outcome::Denied),
            (State::NoKey, Outcome::InvalidInput),
            (State::Changed, Outcome::Unreadable),
            (State::Unreadable, Outcome::Unreadable),
            (State::NotEncrypted, Outcome::InvalidInput),
            (State::PublicKey, Outcome::InvalidInput),
            (State::Several, Outcome::InvalidInput),
            (State::NotKnown, Outcome::InvalidInput),
        ] {
            assert_eq!(state.outcome(), outcome);
            assert!(state.says().ends_with('.'));
        }
    }

    #[test]
    fn the_content_is_named_after_the_file_and_leads_nowhere() {
        for (file, own) in [
            ("mail.txt.gpg", "mail.txt"),
            ("a.pdf", "a.pdf"),
            ("letter.asc", "letter"),
            (".gpg", "opened"),
            ("../x.pgp", "opened"),
            (&"a".repeat(201), "opened"),
        ] {
            assert_eq!(name(file), own);
        }
    }
}
