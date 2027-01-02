//! Opening an encrypted file of a case with a key that the operator gave weapon. Nothing is guessed: one key is
//! tried once, by a program that is made for the format.
//!
//! The key goes to that program on its standard input. It stands in no argument, no file, no log and no answer, and
//! only its name is kept. The original stays encrypted.

use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize, Serializer};
use serde_json::{json, Value};
use weapon_cases::document::{self, Beside, Document, Said, Went, CUT};
use weapon_cases::encrypted::{self, judge, Seen, State};
use weapon_cases::intake::{because, Aside, Raw};
use weapon_cases::{store, Act, Case, Cases, Handling, Outcome, Run};

use crate::acquire::with;
use crate::document::Place;
use crate::images::{copies, material};
use crate::operations::{hashed, object, text, Desk};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Open {
    case: String,
    artifact: String,
    #[serde(serialize_with = "unsaid")]
    key: String,
    #[serde(serialize_with = "hashed")]
    by: String,
    #[serde(serialize_with = "hashed")]
    right: String,
}

/// Somebody may write the key itself where its name belongs, and even the hash of a passphrase can be guessed. So the
/// log holds the name only when the configuration knows it.
fn unsaid<S: Serializer>(_: &str, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str("not told")
}

pub(crate) fn form() -> Value {
    object(
        &["case", "artifact", "key", "by", "right"],
        json!({
            "case": text("The id of the case, from `open_case` or `cases`"),
            "artifact": text("The id of the encrypted file, such as a1"),
            "key": text("The name of a [[key]] of the configuration. Never write the key itself"),
            "by": text("Who opens it. The name is a claim; whoever shows a token of their own is noted beside it"),
            "right": text("On what ground the key may be used for this file, such as the consent of its owner. weapon keeps it as your word"),
        }),
        json!({ "case": "c-1-1", "artifact": "a1", "key": "archive", "by": "an analyst",
            "right": "The owner gave us the key and consented in writing" }),
    )
}

/// How it went, and what of it is kept.
struct Tried {
    /// What became of it, in one word. Without an answer of the program it is the outcome.
    state: String,
    outcome: Outcome,
    limits: String,
    version: String,
    code: Option<i32>,
    /// The name, the hash and the length of the content.
    file: Option<(String, String, u64)>,
}

impl Tried {
    fn not(state: State, version: String, code: Option<i32>) -> Self {
        Self {
            state: word(state),
            outcome: state.outcome(),
            limits: state.says().into(),
            version,
            code,
            file: None,
        }
    }

    fn seen(seen: Seen, said: &Said, code: Option<i32>, own: &Own) -> Self {
        let state = judge(seen);
        let mut tried = Self::not(state, said.version.clone(), code);
        if seen.cut {
            tried.limits = CUT.into();
        }
        if state != State::Opened {
            tried.limits += &own.told(said, code);
        }
        tried
    }

    fn unanswered(document: &Document, said: &Said) -> Self {
        let read = document.read(said, &Beside::default());
        Self {
            state: read.outcome.word().into(),
            outcome: read.outcome,
            limits: read.limits,
            version: said.version.clone(),
            code: None,
            file: None,
        }
    }
}

/// What belongs to one try and is told to nobody.
struct Own<'a> {
    program: &'a str,
    key: &'a str,
    folder: &'a Path,
}

impl Own<'_> {
    /// How the program ended, and the first line for people that it said. It is told and never judged: it may hold a
    /// name that the sender of a message chose.
    fn told(&self, said: &Said, code: Option<i32>) -> String {
        let mut lines = said.err.lines().filter(|l| !l.starts_with("[GNUPG:] "));
        let first = lines.find(|l| !l.trim().is_empty()).unwrap_or_default();
        let first = first.replace(&*self.folder.to_string_lossy(), ".");
        let words = crate::catalogue::short(&first, 200);
        // Neither `gpg` nor `qpdf` is known to print a key. If one does, nothing of the line is told.
        let words = match (words.is_empty(), first.contains(self.key)) {
            (true, _) => "said nothing".into(),
            (_, true) => "said something that holds the key, so it is not told".into(),
            _ => format!("said: {words}"),
        };
        let code = code.map_or("by a signal".into(), |code| format!("with code {code}"));
        format!(" `{}` ended {code} and {words}", self.program)
    }
}

fn word(state: State) -> String {
    json!(state).as_str().unwrap_or_default().into()
}

impl Desk<'_> {
    pub(crate) fn open_encrypted(&self, asked: Open) -> Result<Value, String> {
        for (name, text) in [("by", &asked.by), ("right", &asked.right)] {
            if text.trim().is_empty() {
                return Err(format!("`{name}` is empty"));
            }
        }
        let key = self.cfg.key(&asked.key)?;
        let known = with(json!(asked), "key", key.name.as_str());
        self.change("open_encrypted", &known, |shelf| {
            let case = shelf.read(&asked.case)?;
            let from = case.artifact(&asked.artifact)?;
            let began = store::now();
            let of = material(shelf, &case, from)?;
            let [(id, name)] = &of.files[..] else {
                return Err("it is an image in several files, and none of them is an encrypted file".into());
            };
            let document = document::opens(&of.first);
            // One is for the content, and the other for the copy that the program reads.
            let aside = || Aside::new(&copies(self.cfg));
            let (out, aside) = aside().and_then(|out| aside().map(|aside| (out, aside)))?;
            let not = |state| Tried::not(state, "not started".into(), None);
            let tried = match document {
                None => not(State::NotKnown),
                Some(_) if !key.key.is_set() => not(State::NoKey),
                Some(document) => {
                    let to = (out.path(), aside.path(), encrypted::name(name));
                    self.tried(shelf, &case, id, document, to, key.key.reveal().as_bytes())?
                }
            };
            // Only what was opened to its end gets a name, once the case knows of it. All else goes with `out`.
            let called = format!("{}-{}-{}", case.id, from.id, chrono::Utc::now().timestamp_micros());
            let folder = tried.file.is_some().then(|| out.place(&called));
            let mut inputs = vec![from.id.clone()];
            inputs.extend((*id != from.id).then(|| id.clone()));
            let run = Run {
                id: String::new(),
                tool: document.map_or("weapon open_encrypted".into(), Document::told),
                version: tried.version,
                inputs,
                outcome: tried.outcome,
                code: tried.code,
                began,
                ended: store::now(),
                scope: format!("the content of {}, with the key `{}`. On what ground, as told by {}: {}", from.name, asked.key, asked.by, asked.right),
                limits: tried.limits.clone(),
                by: None,
            };
            let files: Vec<_> = tried.file.iter().map(|(name, sha256, bytes)| json!({ "name": name, "sha256": sha256, "bytes": bytes })).collect();
            let told = json!({ "case": case.id, "state": tried.state, "outcome": tried.outcome, "limits": tried.limits,
                "change_would_show": document.is_some_and(|d| d.id == "openpgp"), "folder": folder, "files": files });
            let new = Handling {
                id: String::new(),
                act: Act::Copied,
                artifacts: vec![from.id.clone()],
                by: asked.by.clone(),
                to: None,
                at: None,
                why: format!("opened with the key `{}`: {}", asked.key, asked.right),
                of: None,
                keep_days: None,
            };
            shelf.ran(&case.id, run, self.by()).and_then(|run| {
                let told = with(told, "run", run);
                match folder {
                    None => Ok(told),
                    Some(_) => self.hand_out(shelf, &case.id, new, out, &called).map(|id| with(told, "id", id)),
                }
            })
        })
    }

    /// Let the program of the format try the key, once.
    fn tried(
        &self,
        shelf: &Cases,
        case: &Case,
        id: &str,
        document: &'static Document,
        (folder, aside, name): (&Path, &Path, String),
        key: &[u8],
    ) -> Result<Tried, String> {
        let stop = || !self.waited();
        shelf.copy(case, id, &aside.join("encrypted"), &stop)?;
        let place = |into| Place {
            case: &case.id,
            artifact: id,
            folder: Some(aside),
            into,
        };
        let shown = String::from_utf8_lossy(key);
        let own = Own {
            program: &document.program,
            key: &shown,
            folder: aside,
        };
        let pdf = document.id == "pdf_open";
        if pdf {
            // It ends the same way for a wrong key and for a damaged file, unless it is asked for the key alone.
            let first = document::get("pdf_key").expect("the table of the programs has it");
            let (said, code) = self.asks(first, place(None), Some(&first.args), key, None)?;
            if !matches!(said.went, Went::Ended(_)) {
                return Ok(Tried::unanswered(document, &said));
            }
            if code != Some(3) {
                let seen = encrypted::pdf(code, said.err.is_empty(), None);
                let mut tried = Tried::seen(seen, &said, code, &own);
                if code == Some(0) {
                    tried.limits += " Some PDF open without a password and have one for their owner alone. Whether this one does was not asked.";
                }
                return Ok(tried);
            }
        }
        let raw = Raw::new(&folder.join(&name), "").map_err(because("the content"))?;
        let raw = Mutex::new(raw.at_most(self.cfg.most_opened));
        let (said, code) =
            self.asks(document, place(Some(&raw)), Some(&document.args), key, None)?;
        if !matches!(said.went, Went::Ended(_)) {
            return Ok(Tried::unanswered(document, &said));
        }
        let seen = match pdf {
            true => encrypted::pdf(Some(3), true, code),
            false => encrypted::openpgp(&said.err, code, said.cut),
        };
        let mut tried = Tried::seen(seen, &said, code, &own);
        if tried.outcome == Outcome::Found {
            let whole = raw.into_inner().map_err(because("the content"));
            let (sha256, bytes) =
                whole.and_then(|raw| raw.end().map_err(because("the content")))?;
            tried.limits = format!("{} {}", tried.limits, document.limits);
            tried.file = Some((name, sha256, bytes));
        }
        Ok(tried)
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::acquire::tests::{no_case, no_log, stage, Stage};
    use crate::document::Reading;

    const SEALED: &str = "%PDF-1.7 constructed";

    fn given(at: &'static str, spoil: fn(&Reading, &Path)) -> Stage {
        let stage = stage(at, spoil);
        let file = json!({ "case": stage.case, "name": "sealed.pdf", "media": "application/pdf", "source": "s", "text": SEALED });
        stage.ask("add_evidence", file).unwrap();
        stage
    }

    fn open(stage: &Stage, field: &str, value: &str) -> Result<Value, String> {
        stage.armed.store(true, Ordering::Relaxed);
        let words =
            json!({ "case": stage.case, "artifact": "a1", "key": "k", "by": "b", "right": "r" });
        stage.ask("open_encrypted", with(words, field, value))
    }

    /// The folder in which the content is written, beside the one that the program sees.
    fn no_place(asked: &Reading, _: &Path) {
        let own = asked.folder.unwrap();
        for beside in std::fs::read_dir(own.parent().unwrap()).unwrap() {
            let beside = beside.unwrap().path();
            if beside.file_name() != own.file_name() {
                std::fs::remove_dir_all(beside).unwrap();
            }
        }
    }

    fn no_content(asked: &Reading, _: &Path) {
        let died = catch_unwind(AssertUnwindSafe(|| {
            let _held = asked.into.unwrap().lock();
            panic!("constructed");
        }));
        assert!(died.is_err());
    }

    /// Where the case keeps the encrypted file.
    fn kept(dir: PathBuf) -> Option<PathBuf> {
        let all = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
        let mut found = all.filter_map(|path| match path.is_dir() {
            true => kept(path),
            false => (std::fs::read(&path).unwrap() == SEALED.as_bytes()).then_some(path),
        });
        found.next()
    }

    #[test]
    fn a_step_that_fails_leaves_no_content() {
        for (at, spoil, why) in [
            (
                "pdf_key",
                no_log as fn(&Reading, &Path),
                "the audit log cannot be written",
            ),
            ("pdf_key", no_place, "the content: "),
            ("pdf_open", no_content, "the content: "),
            ("pdf_open", no_place, "the copy got no name"),
            ("pdf_open", no_case, "case"),
        ] {
            let stage = given(at, spoil);
            let refused = open(&stage, "by", "b").unwrap_err();
            assert!(refused.contains(why), "{at}: {refused}");
            assert_eq!(stage.left(), 0, "{at}");
        }
    }

    /// A weapon that is killed leaves the content under no name until the case knows of it. When it gets none, the case
    /// says so.
    #[test]
    fn no_content_has_a_name_before_the_case_knows_of_it() {
        let stage = given("pdf_open", no_place);
        open(&stage, "by", "b").unwrap_err();
        let case = json!({ "case": stage.case, "view": "custody" });
        let shown = stage.ask("case", case).unwrap();
        let all = shown["shown"].as_array().unwrap().iter();
        let what: Vec<_> = all.map(|s| s["what"].as_str().unwrap()).collect();
        assert_eq!(what[what.len() - 2..], ["copied", "copy_disposed"]);
    }

    #[test]
    fn a_file_that_was_taken_over_is_opened_by_its_record_and_an_image_in_parts_is_not() {
        let stage = given("never", no_log);
        std::fs::create_dir(&stage.cfg.intake).unwrap();
        let mut next = b"EVF\x09\x0d\x0a\xff\x00".to_vec();
        next.extend([b"next\0", &[0; 71][..]].concat());
        let done = [&next[..8], b"done\0", &[0; 71][..]].concat();
        for (name, bytes) in [
            ("s.pdf", SEALED.as_bytes()),
            ("d.E01", &next),
            ("d.E02", &done),
        ] {
            std::fs::write(stage.cfg.intake.join(name), bytes).unwrap();
        }
        let take = |name: &str| {
            let file = json!({ "case": stage.case, "name": name, "kind": "handed_over", "source": "s", "by": "b" });
            let taken = stage.ask("take_over", file).unwrap();
            open(&stage, "artifact", taken["id"].as_str().unwrap())
        };
        assert_eq!(take("s.pdf").unwrap()["state"], "opened");
        assert!(take("d.E01").unwrap_err().contains("several files"));
    }

    #[test]
    fn what_a_killed_weapon_left_goes_when_the_cases_are_next_opened() {
        let stage = given("never", no_log);
        let used = Aside::new(&copies(&stage.cfg)).unwrap();
        std::fs::write(used.path().join("content"), "a part").unwrap();
        let roots = [copies(&stage.cfg), stage.dir.join("audit.jsonl.cases")];
        let left = roots.map(|root| root.join(".take-0123456789abcdef"));
        for folder in &left {
            std::fs::create_dir(folder).unwrap();
            std::fs::write(folder.join("content"), "a part").unwrap();
        }
        stage.ask("cases", json!({})).unwrap();
        assert!(!left.iter().any(|folder| folder.exists()));
        assert!(used.path().join("content").exists());
    }

    #[test]
    fn what_is_not_there_is_not_opened() {
        let mut stage = given("never", no_log);
        for (field, value, why) in [
            ("case", "c-0-0", "no such case"),
            ("artifact", "a9", "a9"),
            ("key", "a secret", "no key with that name; there are k"),
            ("right", " ", "`right` is empty"),
        ] {
            let refused = open(&stage, field, value).unwrap_err();
            assert!(refused.contains(why), "{field}: {refused}");
            assert!(!refused.contains("a secret"));
        }
        assert_eq!(open(&stage, "by", "b").unwrap()["state"], "opened");
        let lookups = std::mem::take(&mut stage.cfg.lookups);
        assert!(open(&stage, "by", "b").is_err());
        stage.cfg.lookups = lookups;
        let file = kept(stage.dir.join("audit.jsonl.cases")).unwrap();
        std::fs::write(&file, SEALED.replace("con", "CON")).unwrap();
        assert!(open(&stage, "by", "b").is_err());
        std::fs::remove_dir_all(copies(&stage.cfg)).unwrap();
        std::fs::write(copies(&stage.cfg), "a file").unwrap();
        assert!(open(&stage, "by", "b").is_err());
        std::fs::remove_file(file).unwrap();
        assert!(open(&stage, "by", "b").is_err());
    }
}
