//! Taking an image of a medium that the operator named. Every caller may see what it would read, what it needs and
//! where it goes. Only a person at the command line starts it, and only what was shown.
//!
//! weapon takes no right that the user does not have. What the program wrote becomes an image of the case when its
//! verification found in it what was read. Otherwise nothing is left of it but the entry that it was tried.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use weapon_cases::acquisition::{self, belonging, Acquisition, Given, Segment};
use weapon_cases::document::{self, Beside, Document, Said, Went, CUT};
use weapon_cases::image::{Agrees, Judged};
use weapon_cases::intake::{free_at, Aside, Folder, Taken, SPARE};
use weapon_cases::medium::{look, Is, No};
use weapon_cases::taking::{taken, took, End, Range, Took};
use weapon_cases::who::Kind;
use weapon_cases::{journal, store, Case, Cases, Outcome, Run};

use crate::cases::{cases, hashed_too};
use crate::config;
use crate::document::{Answered, Place};
use crate::images::copies;
use crate::operations::{hashed, object, text, Desk};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Acquire {
    case: String,
    medium: String,
    #[serde(serialize_with = "hashed")]
    source: String,
    #[serde(serialize_with = "hashed")]
    by: String,
    #[serde(serialize_with = "hashed")]
    write_protection: String,
    #[serde(default, serialize_with = "hashed_too")]
    consistency: Option<String>,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    bytes: Option<u64>,
    #[serde(default)]
    start: bool,
    #[serde(default)]
    plan: Option<String>,
}

pub(crate) fn form() -> Value {
    let number = |about: &str| json!({ "type": "integer", "minimum": 0, "multipleOf": 512, "description": about });
    object(
        &["case", "medium", "source", "by", "write_protection"],
        json!({
            "case": text("The id of the case, from `open_case` or `cases`"),
            "medium": text("The name of a [[medium]] of the configuration. No caller gives a path"),
            "source": text("Whose medium it is, or where it was found"),
            "by": text("Who takes the image. weapon does not verify the name"),
            "write_protection": text("How the medium is kept from being changed, or that it is not. weapon cannot see that"),
            "consistency": text("Whether the source changes meanwhile. Needed for a file and for a part of a medium"),
            "offset": number("The first byte, a multiple of 512. Without it, the beginning"),
            "bytes": number("How many bytes, a multiple of 512. Without it, all that follows"),
            "start": { "type": "boolean", "default": false, "description":
                "Without it you get the plan and nothing is read. Only a person at the command line starts it" },
            "plan": text("With `start`: the `plan` that the command line showed. Anything that changed since is refused"),
        }),
        json!({ "case": "c-1-1", "medium": "evidence-stick", "source": "the client", "by": "an analyst",
            "write_protection": "a hardware write blocker" }),
    )
}

/// What is asked for, as it would be done now.
struct Plan<'a> {
    medium: &'a config::Medium,
    range: Range,
    given: Given,
    document: &'static Document,
    args: Vec<String>,
    version: String,
    shown: Value,
    hash: String,
    enough: bool,
}

/// The arguments, with this word for the medium.
fn args(document: &Document, range: &Range, medium: String) -> Vec<String> {
    document.filled(&[
        ("{offset}", range.offset.to_string()),
        ("{bytes}", range.bytes.to_string()),
        ("{medium}", medium),
    ])
}

/// How many bytes lie in the files of a folder.
fn written(folder: &Path) -> u64 {
    let all = std::fs::read_dir(folder).into_iter().flatten().flatten();
    all.filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()
}

impl Acquire {
    /// All that is not the program's to tell. `read_errors` is, and stands here until it has told.
    fn given(&self, range: &Range, is: Is) -> Result<Given, String> {
        let facts = [
            ("range", Some(range.told(&self.medium, is))),
            ("read_errors", Some("not read yet".into())),
            ("write_protection", Some(self.write_protection.clone())),
            ("consistency", self.consistency.clone()),
        ];
        let told = |(name, text): (&str, Option<String>)| Some((name.to_string(), text?));
        let given = Given {
            kind: range.kind(is),
            by: self.by.clone(),
            facts: facts
                .into_iter()
                .filter_map(told)
                .collect::<BTreeMap<_, _>>(),
            reference: None,
        };
        match self.source.trim().is_empty() {
            true => Err("`source` is empty".into()),
            false => given.check().map(|()| given),
        }
    }
}

/// How a run ended, and what there is to say of it.
struct Ended {
    outcome: Outcome,
    limits: String,
}

impl Desk<'_> {
    pub(crate) fn acquire(&self, asked: Acquire) -> Result<Value, String> {
        if asked.start && !self.by_hand() {
            let why = "an image is taken only when a person starts it at the command line, and not a program that weapon started: `weapon case acquire` with the same words shows the `plan`, and `--start` takes it";
            return Err(self.audit.refuse("acquire", self.caller, json!(asked), why));
        }
        self.change("acquire", &asked, |shelf| {
            let case = shelf.read(&asked.case)?;
            let began = store::now();
            match self.planned(&asked, &case)? {
                Err(no) if asked.start => self.entered(shelf, &case, &asked, no, &began),
                Err(no) => Ok(
                    json!({ "case": case.id, "medium": asked.medium, "started": false, "plan": null,
                    "outcome": no.outcome, "limits": no.limits }),
                ),
                Ok(plan) if asked.start => self.started(shelf, &case, &asked, plan, &began),
                Ok(plan) => Ok(plan.shown),
            }
        })
    }

    /// Whether a person asks at the command line.
    fn by_hand(&self) -> bool {
        let person = self.audit.who().is_none_or(|who| who.kind == Kind::Person);
        self.hand.is_some() && person
    }

    /// What would be done, or why it cannot be. Only who may start it learns the hash that starts it, and where the
    /// program lies: the hash is made of the path of the medium too, and a path such as `/dev/disk4` is soon guessed.
    fn planned(&self, asked: &Acquire, case: &Case) -> Result<Result<Plan<'_>, Ended>, String> {
        let medium = self.cfg.medium(&asked.medium)?;
        let document = document::get("acquire").expect("the table of the programs has it");
        let is = match look(&medium.path) {
            Ok(is) => is,
            Err(No::Right) => {
                let limits = format!("The user that runs weapon may not read the medium `{}`. weapon takes no higher right; give this user the right to read it, and to read only.", medium.name);
                return Ok(Err(Ended {
                    outcome: Outcome::Denied,
                    limits,
                }));
            }
            Err(No::Other(why)) => return Err(format!("the medium `{}`: {why}", medium.name)),
        };
        let range = Range::of(is.bytes, asked.offset, asked.bytes)?;
        let given = asked.given(&range, is.is)?;
        let place = Place {
            case: &case.id,
            artifact: "",
            folder: None,
            into: None,
        };
        let (said, _) = self.asks(document, place, None, &[], None)?;
        if !matches!(said.went, Went::Ended(_)) {
            let read = document.read(&said, &Beside::default());
            return Ok(Err(Ended {
                outcome: read.outcome,
                limits: read.limits,
            }));
        }
        // The image is written in one of them and copied into the other, and each may be a link to another disk.
        let roots = [copies(self.cfg), cases(self.cfg).root().into()];
        let room = roots.iter().map(|root| free_at(root).unwrap_or(0)).min();
        let (needs, free) = (range.needs() + SPARE, room.unwrap_or(0));
        let mut shown = Map::new();
        shown.extend([
            ("case".to_string(), json!(case.id)),
            ("medium".into(), json!(medium.name)),
            ("is".into(), json!(is.is)),
            ("size".into(), json!(range.of)),
            ("offset".into(), json!(range.offset)),
            ("bytes".into(), json!(range.bytes)),
            ("range".into(), json!(given.facts["range"])),
            ("kind".into(), json!(given.kind)),
            ("source".into(), json!(asked.source)),
            ("by".into(), json!(asked.by)),
            ("write_protection".into(), json!(asked.write_protection)),
            ("consistency".into(), json!(asked.consistency)),
            (
                "command".into(),
                json!(document.told_with(&args(document, &range, medium.name.clone()))),
            ),
            ("version".into(), json!(said.version)),
            ("seconds".into(), json!(document.seconds)),
        ]);
        // The place is part of it, and is not told.
        let secret = json!([shown, medium.path, said.at]).to_string();
        let hash = journal::hash(secret.as_bytes());
        let limits = match self.by_hand() {
            true => {
                shown.extend([("program".to_string(), json!(said.at)), ("plan".into(), json!(hash))]);
                "Nothing was read from the medium but its size. Start it with the same words and `--start` with the `plan`."
            }
            false => "Nothing was read from the medium but its size. A person starts it at the command line: `weapon case acquire` with the same words shows this plan with its hash, and `--start` with that hash takes the image.",
        };
        shown.extend([
            ("needs".to_string(), json!(needs)),
            ("free".into(), json!(free)),
            ("enough".into(), json!(free >= needs)),
            ("started".into(), json!(false)),
            ("limits".into(), json!(limits)),
        ]);
        Ok(Ok(Plan {
            args: args(document, &range, medium.path.display().to_string()),
            shown: Value::Object(shown),
            version: said.version,
            medium,
            range,
            given,
            document,
            hash,
            enough: free >= needs,
        }))
    }

    /// Enter in the case that it was tried and left nothing.
    fn entered(
        &self,
        shelf: &Cases,
        case: &Case,
        asked: &Acquire,
        no: Ended,
        began: &str,
    ) -> Result<Value, String> {
        let tool = format!("ewfacquire {}", asked.medium);
        let scope = format!("an image of the medium `{}`", asked.medium);
        let run = run_of((tool, "not started".into(), None), began, scope, &no);
        self.without(shelf, (&case.id, &asked.medium), run)
    }

    /// Enter a run that left no image, and answer with it.
    fn without(
        &self,
        shelf: &Cases,
        (case, medium): (&str, &str),
        run: Run,
    ) -> Result<Value, String> {
        let told = json!({ "case": case, "medium": medium, "started": true, "id": null,
            "outcome": run.outcome, "limits": run.limits });
        let run = shelf.ran(case, run, self.by());
        run.map(|run| with(told, "run", run))
    }

    fn started(
        &self,
        shelf: &Cases,
        case: &Case,
        asked: &Acquire,
        plan: Plan,
        began: &str,
    ) -> Result<Value, String> {
        if asked.plan.as_ref() != Some(&plan.hash) {
            return Err("this is not what the plan showed: the medium, the program or what is asked for is another one. Ask for the plan again and read it".into());
        }
        if !plan.enough {
            return Err(format!(
                "there is too little room: it needs {} bytes, and {} are free",
                plan.shown["needs"], plan.shown["free"]
            ));
        }
        let aside = Aside::new(&copies(self.cfg))?;
        let (folder, range) = (aside.path(), plan.range);
        let place = || Place {
            case: &case.id,
            artifact: "",
            folder: Some(folder),
            into: None,
        };
        let beat = || {
            let done = written(folder);
            self.hand.iter().for_each(|hand| hand(done, range.bytes));
        };
        let (said, code) = self.asks(plan.document, place(), Some(&plan.args), &[], Some(&beat))?;
        let name = plan.medium.name.as_str();
        let tool = plan
            .document
            .told_with(&args(plan.document, &range, name.into()));
        let run = |end: &Ended| {
            let program = (tool.clone(), plan.version.clone(), code);
            run_of(program, began, plan.given.facts["range"].clone(), end)
        };
        let no = match heard(&plan, &said, code) {
            Err(no) => no,
            Ok(took) => {
                let check = document::get("acquired").expect("the table of the programs has it");
                let verified = self.read_with(check, place(), &[], &Beside::default())?;
                match found(&took, &verified, &range) {
                    Err(no) => no,
                    Ok(()) => {
                        let end = Ended {
                            outcome: took.end.outcome(),
                            limits: match took.end {
                                End::ReadErrors => format!(
                                    "{} {}.",
                                    plan.document.limits,
                                    took.errors(&plan.document.program)
                                ),
                                _ => plan.document.limits.clone(),
                            },
                        };
                        // The case hears of the run when it holds the image, and not before.
                        match self.taken(shelf, asked, &plan, (folder, began), &took, run(&end)) {
                            Ok(taken) => {
                                return self.kept(shelf, &plan, (&taken, began), &took, (end, verified))
                            }
                            Err(why) => Ended {
                                outcome: [Outcome::Cancelled, Outcome::OverLimit][usize::from(self.waited())],
                                limits: format!("The image was made and verified, and the case could not take it: {why}."),
                            },
                        }
                    }
                }
            }
        };
        let no = Ended {
            outcome: no.outcome,
            limits: format!(
                "{} Nothing was taken into the case, and the {} bytes that were written are deleted.",
                no.limits,
                written(folder)
            ),
        };
        self.without(shelf, (&case.id, name), run(&no))
    }

    /// Take the image into the case, with the run that made it.
    fn taken(
        &self,
        shelf: &Cases,
        asked: &Acquire,
        plan: &Plan,
        (folder, began): (&Path, &str),
        took: &Took,
        run: Run,
    ) -> Result<Taken, String> {
        let program = format!("{} {}", plan.document.program, plan.version);
        let mut given = plan.given.clone();
        let errors = took.errors(&program);
        given.facts.insert("read_errors".into(), errors);
        let untold = given.untold();
        let files = Folder::open(folder).and_then(|inside| {
            let of_it =
                |name: &String| acquisition::segment(name).is_some_and(|(stem, _)| stem == "image");
            let there = inside
                .names()
                .map(|all| all.into_iter().filter(of_it).collect::<Vec<_>>());
            let names = there.map(|there| belonging("image.E01", &there).0);
            // Without the first part there is no image, whatever else is there.
            let first = inside.file("image.E01");
            names.and_then(|names| {
                let all = names.iter().map(|name| inside.file(name));
                first.and_then(|_| all.collect::<Result<Vec<_>, _>>())
            })
        });
        let record = |segments: Vec<Segment>| {
            let record = Acquisition {
                form: acquisition::FORM.into(),
                given,
                untold,
                segments,
                missing: Vec::new(),
                vouched_from: store::now(),
                compared: Agrees::NotGiven,
                run: None,
            };
            (record, Some(run))
        };
        let from = (asked.source.as_str(), Some(began.to_string()));
        let stop = || !self.waited();
        files.and_then(|files| shelf.take(&asked.case, &files, from, record, self.by(), &stop))
    }

    /// Enter the verification of an image that the case took, so that a working copy can be made of it.
    fn kept(
        &self,
        shelf: &Cases,
        plan: &Plan,
        (taken, began): (&Taken, &str),
        took: &Took,
        (end, verified): (Ended, Answered),
    ) -> Result<Value, String> {
        let case = plan.shown["case"].as_str().unwrap_or_default();
        let of = &taken.record;
        let [en, cs] = of.given.kind.admits();
        let told = json!({ "case": case, "medium": plan.medium.name, "started": true, "id": taken.id,
            "outcome": end.outcome, "limits": end.limits, "run": of.run, "sha256": taken.sha256,
            "content_sha256": took.sha256, "kind": of.given.kind, "segments": of.segments, "untold": of.untold,
            "admits": { "en": en, "cs": cs } });
        let check = document::get("acquired").expect("the table of the programs has it");
        let end = Ended {
            outcome: verified.read.outcome,
            limits: verified.read.limits,
        };
        let program = (check.told(), verified.version, verified.code);
        let mut checked = run_of(program, began, "image.E01".into(), &end);
        let ids = of.segments.iter().map(|s| s.artifact.clone());
        checked.inputs = std::iter::once(taken.id.clone()).chain(ids).collect();
        let parts = verified.read.parts;
        let made = shelf.ran(case, checked, self.by()).and_then(|run| {
            shelf.read(case).and_then(|now| {
                let from = now.artifact(&taken.id);
                from.and_then(|from| self.keep(shelf, from, case, &run, &parts))
            })
        });
        made.map(|made| with(told, "verification", json!(made)))
    }
}

/// A run of a program, with its command line, its version and its exit code.
fn run_of(
    (tool, version, code): (String, String, Option<i32>),
    began: &str,
    scope: String,
    end: &Ended,
) -> Run {
    Run {
        id: String::new(),
        tool,
        version,
        inputs: Vec::new(),
        outcome: end.outcome,
        code,
        began: began.into(),
        ended: store::now(),
        scope,
        limits: end.limits.clone(),
        by: None,
    }
}

/// An answer with one more field.
pub(crate) fn with(mut told: Value, name: &str, value: impl Into<Value>) -> Value {
    told[name] = value.into();
    told
}

/// What the program said, when it read to the end. Else why there is no image.
fn heard(plan: &Plan, said: &Said, code: Option<i32>) -> Result<Took, Ended> {
    if !matches!(said.went, Went::Ended(_)) {
        let read = plan.document.read(said, &Beside::default());
        return Err(Ended {
            outcome: read.outcome,
            limits: read.limits,
        });
    }
    if said.cut {
        return Err(Ended {
            outcome: Outcome::Unreadable,
            limits: CUT.into(),
        });
    }
    // It names the place of the medium, which no caller learns.
    let words = format!("{}{}", String::from_utf8_lossy(&said.out), said.err);
    let words = words.replace(&plan.medium.path.display().to_string(), &plan.medium.name);
    let took = took(&words, code, plan.range.of);
    if taken(took.end, true) {
        return Ok(took);
    }
    let limits = match (took.end, took.why.is_empty()) {
        (End::Cut, _) => "The program was stopped before it had read all.".into(),
        (_, true) => "The program did not say that it read all.".into(),
        (_, false) => format!("The program could not do it: {}", took.why),
    };
    Err(Ended {
        outcome: took.end.outcome(),
        limits,
    })
}

/// Whether the verification found in the image what was read. One that did not end says nothing of the image, so it
/// is told as what it was.
fn found(took: &Took, verified: &Answered, range: &Range) -> Result<(), Ended> {
    let Some(judged) = verified.read.parts.first() else {
        return Err(Ended {
            outcome: verified.read.outcome,
            limits: format!(
                "The image was made and is not verified. {}",
                verified.read.limits
            ),
        });
    };
    let judged = serde_json::from_slice::<Judged>(&judged.bytes);
    let holds = judged.is_ok_and(|judged| took.is_in(&judged, range));
    taken(took.end, holds).then_some(()).ok_or_else(|| Ended {
        outcome: Outcome::Unreadable,
        limits: "The program said that it was done, and the verification did not find in the image what was read.".into(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::audit::Audit;
    use crate::document::Reading;
    use crate::lookup::Lookups;
    use crate::Config;

    /// What goes wrong while a program works, given what it was asked and the folder of the log.
    type Spoil = fn(&Reading, &Path);

    /// A case with the programs as stand-ins inside this process. Armed, one of them spoils something.
    pub(crate) struct Stage {
        pub cfg: Config,
        pub dir: PathBuf,
        pub case: String,
        pub armed: Arc<AtomicBool>,
    }

    impl Drop for Stage {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).unwrap();
        }
    }

    macro_rules! recorded {
        ($name:literal) => {
            include_str!(concat!("../../weapon-cases/tests/images/", $name))
        };
    }

    fn answers(asked: &Reading) -> Said {
        let (mut out, mut code) = ("", 0);
        match asked.document.id.as_str() {
            "acquire" if asked.args.is_some() => {
                let mut image = b"EVF\x09\x0d\x0a\xff\x00constructed".to_vec();
                image.extend([b"done\0", &[0; 71][..]].concat());
                std::fs::write(asked.folder.unwrap().join("image.E01"), image).unwrap();
                asked.beat.unwrap()();
                out = recorded!("acquired.txt");
            }
            "acquired" => out = recorded!("acquired-verified.txt"),
            "pdf_key" => code = 3,
            "pdf_open" => {
                let into = asked.into.unwrap();
                into.lock().unwrap().write_all(b"content").unwrap();
            }
            _ => {}
        }
        Said {
            version: "1".into(),
            went: Went::Ended(Some(code)),
            out: out.into(),
            ..Said::default()
        }
    }

    pub(crate) fn stage(at: &'static str, spoil: Spoil) -> Stage {
        static ONE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let one = ONE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("weapon-steps-{one}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        std::fs::write(dir.join("medium"), vec![7; 4 << 20]).unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let (now, beside) = (armed.clone(), dir.clone());
        let asks = Lookups::default().reading(Arc::new(move |asked| {
            let said = answers(asked);
            let what = asked.args.map_or("version", |_| &asked.document.id);
            if what == at && now.load(Ordering::Relaxed) {
                spoil(asked, &beside);
            }
            said
        }));
        let cfg = Config {
            audit_log: dir.join("audit.jsonl"),
            media: vec![config::Medium {
                name: "disk".into(),
                path: dir.join("medium"),
            }],
            intake: dir.join("intake"),
            keys: vec![config::Key {
                name: "k".into(),
                env: "K".into(),
                key: "constructed".into(),
            }],
            asks,
            ..Config::default()
        };
        let mut stage = Stage {
            cfg,
            dir,
            case: String::new(),
            armed,
        };
        let new = json!({ "title": "t", "question": "q", "client": "c", "synthetic": true });
        let opened = stage.ask("open_case", new).unwrap();
        stage.case = opened["case"].as_str().unwrap().into();
        stage
    }

    impl Stage {
        pub(crate) fn ask(&self, name: &str, input: Value) -> Result<Value, String> {
            let desk = Desk {
                cfg: &self.cfg,
                audit: Audit::new(&self.cfg.audit_log),
                caller: "test",
                gone: Arc::default(),
                until: None,
                hand: Some(&|_, _| ()),
            };
            desk.run(name, input)
        }

        /// What lies where the copies lie. What failed leaves nothing there.
        pub(crate) fn left(&self) -> usize {
            std::fs::read_dir(copies(&self.cfg)).map_or(0, Iterator::count)
        }

        fn words(&self) -> Value {
            json!({ "case": self.case, "medium": "disk", "source": "s", "by": "b",
                "write_protection": "w", "consistency": "c" })
        }
    }

    pub(crate) fn no_log(_: &Reading, dir: &Path) {
        std::fs::remove_file(dir.join("audit.jsonl")).unwrap();
        std::fs::create_dir(dir.join("audit.jsonl")).unwrap();
    }

    pub(crate) fn no_case(_: &Reading, dir: &Path) {
        std::fs::remove_dir_all(dir.join("audit.jsonl.cases")).unwrap();
    }

    fn no_image(asked: &Reading, _: &Path) {
        std::fs::remove_file(asked.folder.unwrap().join("image.E01")).unwrap();
    }

    fn started(stage: &Stage) -> Result<Value, String> {
        let plan = stage.ask("acquire", stage.words()).unwrap();
        stage.armed.store(true, Ordering::Relaxed);
        let start = with(
            with(stage.words(), "start", true),
            "plan",
            plan["plan"].clone(),
        );
        stage.ask("acquire", start)
    }

    #[test]
    fn a_step_that_fails_ends_an_acquisition_and_leaves_no_image() {
        let whole = stage("never", no_log);
        let told = started(&whole).unwrap();
        assert_eq!(
            (&told["outcome"], &told["id"]),
            (&json!("found"), &json!("a2"))
        );
        for (at, spoil, why) in [
            (
                "version",
                no_log as Spoil,
                "the audit log cannot be written",
            ),
            ("acquire", no_log, "the audit log cannot be written"),
            ("acquired", no_case, "case"),
        ] {
            let stage = stage(at, spoil);
            let refused = started(&stage).unwrap_err();
            assert!(refused.contains(why), "{at}: {refused}");
            assert_eq!(stage.left(), 0, "{at}");
        }
    }

    /// The operator put the copies on another disk, and that one is full.
    #[test]
    fn the_room_is_measured_where_the_image_will_lie() {
        let stage = stage("never", no_log);
        assert_eq!(stage.ask("acquire", stage.words()).unwrap()["enough"], true);
        // What the system makes of itself has no room for files.
        let mut full = ["/proc", "/dev"].map(Path::new).into_iter();
        let full = full.find(|path| path.is_dir()).unwrap();
        std::os::unix::fs::symlink(full, copies(&stage.cfg)).unwrap();
        let shown = stage.ask("acquire", stage.words()).unwrap();
        assert_eq!(
            (&shown["free"], &shown["enough"]),
            (&json!(0), &json!(false))
        );
    }

    fn nobody_waits(asked: &Reading, _: &Path) {
        asked.gone.store(true, Ordering::Relaxed);
    }

    /// The journal tells the end that the run had, and not that an image was made which the case does not hold.
    #[test]
    fn an_image_that_the_case_did_not_take_is_entered_as_none() {
        for (spoil, outcome, why) in [
            (no_image as Spoil, "limit_exceeded", "image.E01"),
            (nobody_waits, "cancelled", "nobody waited"),
        ] {
            let stage = stage("acquired", spoil);
            let told = started(&stage).unwrap();
            assert_eq!(
                (&told["outcome"], &told["id"]),
                (&json!(outcome), &json!(null))
            );
            let limits = told["limits"].as_str().unwrap();
            let says = limits.contains(why) && limits.contains("Nothing was taken");
            assert!(says, "{limits}");
            let runs = stage.ask("case", json!({ "case": stage.case, "view": "runs" }));
            let runs = runs.unwrap()["shown"].as_array().unwrap().clone();
            assert_eq!((runs.len(), &runs[0]["outcome"]), (1, &json!(outcome)));
            assert_eq!(stage.left(), 0);
        }
    }

    /// One that was stopped, that is not there, or whose words are not all read did not fail: it says nothing.
    #[test]
    fn a_verification_that_did_not_end_is_told_as_what_it_was() {
        for (id, went, cut, outcome, why) in [
            (
                "acquired",
                Went::Left,
                false,
                "cancelled",
                "is not verified",
            ),
            (
                "acquired",
                Went::TooLong,
                false,
                "limit_exceeded",
                "is not verified",
            ),
            (
                "acquired",
                Went::Missing("nowhere".into()),
                false,
                "dependency_missing",
                "is not verified",
            ),
            (
                "acquired",
                Went::Ended(Some(0)),
                true,
                "contract_failed",
                "told more than weapon reads",
            ),
            (
                "acquire",
                Went::Ended(Some(0)),
                true,
                "contract_failed",
                "told more than weapon reads",
            ),
        ] {
            let mut stage = stage("never", no_log);
            stage.cfg.asks = Lookups::default().reading(Arc::new(move |asked| {
                let said = answers(asked);
                match asked.document.id == id && asked.args.is_some() {
                    true => Said {
                        went: went.clone(),
                        cut,
                        ..said
                    },
                    false => said,
                }
            }));
            let told = started(&stage).unwrap();
            let ends = (&told["outcome"], &told["id"]);
            assert_eq!(ends, (&json!(outcome), &json!(null)), "{told}");
            let limits = told["limits"].as_str().unwrap();
            let says = limits.contains(why) && !limits.contains("did not find");
            assert!(says, "{limits}");
        }
    }

    #[test]
    fn what_cannot_be_read_is_not_planned() {
        let mut stage = stage("never", no_log);
        for (field, value, why) in [
            ("case", json!("c-0-0"), "no such case"),
            ("medium", json!("other"), "disk"),
            ("offset", json!(4 << 20), ""),
            ("bytes", json!(100), "512"),
            ("source", json!(" "), "`source` is empty"),
            ("consistency", json!(null), "consistency"),
        ] {
            let refused = stage.ask("acquire", with(stage.words(), field, value));
            let refused = refused.unwrap_err();
            assert!(refused.contains(why), "{field}: {refused}");
        }
        // A file of a thousand GiB that holds nothing needs the room of two all the same.
        let large = std::fs::File::create(stage.dir.join("medium")).unwrap();
        large.set_len(1000 << 30).unwrap();
        let roomy = stage.ask("acquire", stage.words()).unwrap()["enough"] == true;
        let refused = format!("{:?}", started(&stage));
        assert!(roomy || refused.contains("too little room"), "{refused}");
        large.set_len(512).unwrap();
        let asks = stage.cfg.asks.clone();
        stage.cfg.asks = Lookups::default().reading(Arc::new(|asked| Said {
            went: Went::Missing("nowhere".into()),
            ..answers(asked)
        }));
        let missing = stage.ask("acquire", stage.words()).unwrap();
        assert_eq!(
            (&missing["outcome"], &missing["plan"]),
            (&json!("dependency_missing"), &json!(null))
        );
        stage.cfg.asks = asks;
        std::fs::write(copies(&stage.cfg), "a file").unwrap();
        assert!(started(&stage)
            .unwrap_err()
            .contains("a folder for the copy"));
        stage.cfg.lookups = 0;
        assert!(stage.ask("acquire", stage.words()).is_err());
    }
}
