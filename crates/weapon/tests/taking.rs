//! An image of a medium that the operator named, and an encrypted file with a key that the operator gave, through
//! every door. The programs of the first tests are stand-ins that answer with what the real ones were recorded
//! saying, and write down which words and which surroundings they got. The last tests ask the real ones and run in
//! `scripts/neighbours.sh`. Every medium, file and key is constructed.

mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use common::Weapon;
use serde_json::{json, Value};

const KEY: &str = "right horse battery 4711";
const WRONG: &str = "another horse 4712";
const CONTENT: &str = "the content of a constructed file\n";

fn hash(bytes: &[u8]) -> String {
    weapon_cases::journal::hash(bytes)
}

fn recorded(name: &str) -> String {
    let own = Path::new(env!("CARGO_MANIFEST_DIR")).join("../weapon-cases/tests");
    std::fs::read_to_string(own.join(name)).unwrap()
}

/// The keys stand in the surroundings of this process, and weapon gets them from there.
fn keys() {
    std::env::set_var("WEAPON_TEST_KEY", KEY);
    std::env::set_var("WEAPON_TEST_WRONG", WRONG);
}

/// Put the stand-ins first on the PATH of this process. Each refuses when it sees a key anywhere but in its input.
fn stand_ins() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        keys();
        let dir = std::env::temp_dir().join(format!("weapon-taking-bin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["acquired", "acquired-cut", "acquired-full", "acquired-denied", "acquired-verified"] {
            std::fs::write(dir.join(name), recorded(&format!("images/{name}.txt"))).unwrap();
        }
        for one in recorded("encrypted/openpgp.txt").split("== ").skip(1) {
            let (head, said) = one.split_once('\n').unwrap();
            let what = head.split(' ').next().unwrap();
            std::fs::write(dir.join(format!("gpg-{what}")), said).unwrap();
        }
        std::fs::write(dir.join("content"), CONTENT).unwrap();
        let d = dir.display();
        let known = "33c3342bacc8ffa626e4f30007ebc2fb92320a363dcd8551e634d648fe6b4926";
        // What a medium or a file holds says how the program has to answer.
        let how = |file: &str| format!("how=$(LC_ALL=C grep -a -o 'how=[a-z-]*' {file})\n");
        for (name, script) in [
            ("ewfacquire", format!(
                "for last in \"$@\"; do :; done\n{}\
                 while [ \"$1\" != -B ]; do shift; done; bytes=$2; size=$(($(wc -c < \"$last\")))\n\
                 image() {{ printf 'EVF\\t\\r\\n\\377\\000%s\\nbytes=%s\\n' \"$how\" \"$bytes\" > image.E01\n\
                   printf 'done\\000' >> image.E01; head -c 71 /dev/zero >> image.E01; }}\n\
                 say() {{ sed -e \"s/4194304 bytes/$size bytes/\" \"$1\"; }}\n\
                 case $how in\n\
                 how=slow) image; trap \"echo closed > '{d}/closed'; exit 1\" INT; while :; do sleep 0.05; done;;\n\
                 how=deaf) image; trap '' INT; echo $$ > '{d}/deaf'; while :; do sleep 0.05; done;;\n\
                 how=cut) image; cat '{d}/acquired-cut'; exit 1;;\n\
                 how=killed) image; kill -KILL $$;;\n\
                 how=full) image; cat '{d}/acquired-full'; exit 1;;\n\
                 how=silent) image;;\n\
                 how=refused) sed \"s#/media/denied.raw#$last#\" '{d}/acquired-denied' >&2; exit 1;;\n\
                 how=grown) image; cat '{d}/acquired';;\n\
                 how=errors) image; say '{d}/acquired' | sed 's/^ewfacquire: SUCCESS//'\n\
                   printf 'Errors reading device:\\n\\ttotal number: 1\\n\\tat sector(s): 2 - 3 number: 2 (offset: 0x0400 of size: 1024)\\n\\newfacquire: SUCCESS\\n';;\n\
                 *) image; say '{d}/acquired';; esac",
                how("\"$last\"")
            )),
            ("ewfverify", format!(
                "{}bytes=$(LC_ALL=C grep -a -o 'bytes=[0-9]*' image.E01)\n\
                 case $how in how=other) own={};; *) own={known};; esac\n\
                 sed -e \"s/(4194304 bytes)/(${{bytes#bytes=}} bytes)/\" -e \"s/{known}/$own/\" '{d}/acquired-verified'",
                how("image.E01"),
                "0".repeat(64)
            )),
            ("gpg", format!(
                "{}IFS= read -r key\n[ -z \"$(ls -A | grep -v '^encrypted$')\" ] || exit 9\n\
                 [ \"$key\" = '{KEY}' ] || {{ cat '{d}/gpg-wrong' >&2; exit 2; }}\n\
                 case $how in\n\
                 how=slow) cat '{d}/content'; exec sleep 60;;\n\
                 how=changed|how=cut|how=no-check|how=two-messages|how=two-messages-other) cat '{d}/content'; cat \"{d}/gpg-${{how#how=}}\" >&2; exit 2;;\n\
                 how=private-key) cat '{d}/gpg-private-key' >&2; exit 2;;\n\
                 how=signed-only) cat '{d}/content'; cat '{d}/gpg-signed-only' >&2;;\n\
                 how=named|how=two-keys) cat '{d}/content'; cat \"{d}/gpg-${{how#how=}}\" >&2;;\n\
                 how=some|how=many) cat '{d}/content'; n=200; [ $how = how=some ] || n=40000\n\
                   i=0; while [ $i -lt $n ]; do echo '[GNUPG:] ENC_TO 0000000000000000 18 0'; i=$((i+1)); done >&2\n\
                   cat '{d}/gpg-opened' >&2;;\n\
                 *) cat '{d}/content'; echo \"gpg $*\"; env; cat '{d}/gpg-opened' >&2;; esac",
                how("encrypted")
            )),
            ("qpdf", format!(
                "{}IFS= read -r key\n\
                 if [ \"$1\" = --requires-password ]; then\n\
                   case $how in how=plain) exit 2;; how=odd) printf '\\033[1mdamaged\\n' >&2; exit 2;; how=dead) kill -KILL $$;;\n\
                   how=hangs) exec sleep 60;; esac\n\
                   [ \"$key\" = '{KEY}' ] && exit 3; exit 0\n\
                 fi\n\
                 cat '{d}/content'; echo \"qpdf $*\"; env; [ \"$how\" != how=mended ] || {{ echo 'operation succeeded with warnings' >&2; exit 3; }}\n\
                 [ \"$how\" != how=prints ] || {{ echo \"no such password: $key\" >&2; exit 5; }}",
                how("encrypted")
            )),
        ] {
            let version = format!("case $1 in -V|--version) echo '{name} 20140817'; exit 0;; esac");
            // It may write no file, so it refuses by itself when it sees what only its input may hold.
            let seen = format!("case \"$* $(env)\" in *'{KEY}'*|*WEAPON_TEST_*) exit 9;; esac");
            let file = dir.join(name);
            std::fs::write(&file, format!("#!/bin/sh\n{version}\n{seen}\n{script}\n")).unwrap();
            std::fs::set_permissions(&file, PermissionsExt::from_mode(0o755)).unwrap();
        }
        let path = std::env::var("PATH").unwrap();
        std::env::set_var("PATH", format!("{d}:{path}"));
        dir
    })
}

struct Place {
    weapon: Weapon,
    case: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        // A server that is killed does not say which of its lines ran.
        self.weapon.stop();
        let _ = std::fs::remove_dir_all(&self.weapon.dir);
    }
}

/// Of `media` each is a file with this content, under its name.
fn place(name: &str, media: &[(&str, Vec<u8>)], more: &str) -> Place {
    let dir = std::env::temp_dir().join(format!("weapon-taking-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for folder in ["tree", "intake", "media"] {
        std::fs::create_dir_all(dir.join(folder)).unwrap();
    }
    let dir = dir.canonicalize().unwrap();
    let mut config = format!(
        "audit_log = 'audit.jsonl'\nroot = 'tree'\nintake = 'intake'\nbind = '{}'\nlocal_token = 'local'\n{more}",
        common::ANY
    );
    for (name, bytes) in media {
        let path = dir.join("media").join(name);
        std::fs::write(&path, bytes).unwrap();
        config += &format!("[[medium]]\nname = '{name}'\npath = '{}'\n", path.display());
    }
    for (name, env) in [
        ("archive", "WEAPON_TEST_KEY"),
        ("other", "WEAPON_TEST_WRONG"),
        ("lost", "WEAPON_TEST_NOT_SET"),
    ] {
        config += &format!("[[key]]\nname = '{name}'\nenv = '{env}'\n");
    }
    std::fs::write(dir.join("weapon.toml"), config).unwrap();
    let weapon = Weapon::serve(dir);
    let new = json!({ "title": "Constructed", "question": "What is on it?", "client": "Nobody", "synthetic": true });
    let case = weapon.http("open_case", &new).unwrap()["case"]
        .as_str()
        .unwrap()
        .into();
    Place { weapon, case }
}

/// A medium of 8192 bytes that says how the stand-in answers.
fn medium(how: &str) -> Vec<u8> {
    let mut all = format!("how={how}\n").into_bytes();
    all.resize(8192, 0);
    all
}

const SOURCE: &str = "the office of a constructed client";
const PROTECTED: &str = "a write blocker of a constructed make";

impl Place {
    fn words<'a>(&'a self, medium: &'a str) -> Vec<&'a str> {
        vec![
            "case",
            "acquire",
            &self.case,
            medium,
            "--source",
            SOURCE,
            "--by",
            "ann",
            "--write-protection",
            PROTECTED,
            "--consistency",
            "nobody wrote to it",
        ]
    }

    fn plan(&self, medium: &str, more: &[&str]) -> Result<Value, String> {
        self.weapon.cli(&[&self.words(medium), more].concat())
    }

    fn start(&self, medium: &str) -> Value {
        let plan = self.plan(medium, &[]).unwrap();
        self.plan(medium, &["--start", plan["plan"].as_str().unwrap()])
            .unwrap()
    }

    fn add(&self, name: &str, text: &[u8]) -> Value {
        std::fs::write(self.weapon.dir.join("intake").join(name), text).unwrap();
        let input = json!({ "case": self.case, "name": name, "kind": "handed_over", "source": "s", "by": "ann" });
        self.weapon.http("take_over", &input).unwrap()["segments"][0]["artifact"].clone()
    }

    fn open(&self, artifact: &Value, key: &str) -> Result<Value, String> {
        let input = json!({ "case": self.case, "artifact": artifact, "key": key, "by": "ann", "right": "the owner consented" });
        self.weapon.http("open_encrypted", &input)
    }

    fn view(&self, view: &str) -> Vec<Value> {
        let shown = self
            .weapon
            .http("case", &json!({ "case": self.case, "view": view }))
            .unwrap();
        shown["shown"].as_array().unwrap().clone()
    }

    /// The folders of the copies, those without a name among them.
    fn copies(&self) -> usize {
        let all = std::fs::read_dir(self.weapon.dir.join("audit.jsonl.copies"));
        all.into_iter().flatten().count()
    }

    /// Everything weapon wrote: the log, the cases and the copies.
    fn wrote(&self) -> String {
        fn all(folder: &Path, text: &mut String) {
            for entry in std::fs::read_dir(folder).unwrap().flatten() {
                match entry.path().is_dir() {
                    true => all(&entry.path(), text),
                    false => {
                        *text += &String::from_utf8_lossy(&std::fs::read(entry.path()).unwrap())
                    }
                }
            }
        }
        let mut text = String::new();
        for name in ["audit.jsonl", "audit.jsonl.cases", "audit.jsonl.copies"] {
            let path = self.weapon.dir.join(name);
            match path.is_dir() {
                true => all(&path, &mut text),
                false => text += &std::fs::read_to_string(&path).unwrap_or_default(),
            }
        }
        text
    }
}

#[test]
fn every_door_shows_the_plan_and_only_a_person_at_the_command_line_starts_it() {
    stand_ins();
    let place = place("doors", &[("stick", medium("whole"))], "");
    let input = json!({ "case": place.case, "medium": "stick", "source": SOURCE, "by": "ann",
        "write_protection": PROTECTED, "consistency": "nobody wrote to it" });
    let mut plans = Vec::new();
    for (door, plan) in place
        .weapon
        .everywhere("acquire", &input, &place.words("stick"))
        .into_iter()
        .enumerate()
    {
        let plan = plan.unwrap();
        assert_eq!(
            (
                &plan["size"],
                &plan["bytes"],
                &plan["started"],
                &plan["enough"]
            ),
            (&json!(8192), &json!(8192), &json!(false), &json!(true)),
            "{plan}"
        );
        // A file is not a medium, whatever somebody calls it.
        assert_eq!(
            (&plan["is"], &plan["kind"]),
            (&json!("file"), &json!("logical_export"))
        );
        assert!(
            plan["command"]
                .as_str()
                .unwrap()
                .ends_with("-o 0 -B 8192 -t image stick"),
            "{plan}"
        );
        assert!(plan["range"]
            .as_str()
            .unwrap()
            .starts_with("sectors 0 to 15 of the file that was named as `stick`"));
        assert!(!plan.to_string().contains("media/stick"), "{plan}");
        // The hash is made of the path of the medium, which can be guessed. Who may not start it learns neither the
        // hash nor where the program lies.
        match door {
            0 => {
                assert!(plan["program"].as_str().unwrap().ends_with("/ewfacquire"));
                plans.push(plan["plan"].as_str().unwrap().to_string());
            }
            _ => {
                let all = plan.as_object().unwrap();
                assert!(
                    !all.contains_key("plan") && !all.contains_key("program"),
                    "{plan}"
                );
                assert!(!plan.to_string().contains(&plans[0]), "{plan}");
                assert!(plan["limits"]
                    .as_str()
                    .unwrap()
                    .contains("shows this plan with its hash"));
            }
        }
    }
    assert_eq!(
        (
            place.view("artifacts").len(),
            place.view("runs").len(),
            place.copies()
        ),
        (0, 0, 0)
    );

    let mut start = input.clone();
    start["start"] = json!(true);
    start["plan"] = json!(plans[0]);
    for (door, told) in [
        ("http", place.weapon.http("acquire", &start)),
        ("mcp", place.weapon.mcp("acquire", &start)),
        ("rhai", place.weapon.rhai("acquire", &start)),
        ("a shell of weapon", {
            let words = place
                .words("stick")
                .into_iter()
                .chain(["--start", &plans[0]]);
            let mut command = Weapon::command(&place.weapon.config);
            command.args(words).env("WEAPON_CHILD", "1");
            let out = command.output().unwrap();
            Err(String::from_utf8([out.stdout, out.stderr].concat()).unwrap())
        }),
        ("rhai at the command line", {
            let script = place.weapon.dir.join("start.rhai");
            std::fs::write(
                &script,
                format!("operate(\"acquire\", parse_json(`{start}`))"),
            )
            .unwrap();
            let out = Weapon::command(&place.weapon.config)
                .arg("rhai")
                .arg(&script)
                .output()
                .unwrap();
            let said = [out.stdout, out.stderr].concat();
            Err(String::from_utf8(said).unwrap())
        }),
    ] {
        let why = told.unwrap_err();
        assert!(
            why.contains("only when a person starts it at the command line"),
            "{door}: {why}"
        );
    }
    assert_eq!((place.view("artifacts").len(), place.copies()), (0, 0));
    let log = std::fs::read_to_string(place.weapon.dir.join("audit.jsonl")).unwrap();
    assert_eq!(log.matches("\"asked\":\"acquire\"").count(), 9, "{log}");
    assert!(!log.contains(SOURCE) && !log.contains(PROTECTED) && !log.contains("media/stick"));

    // The person starts what was shown, and the case can work with the image at once.
    let done = place.plan("stick", &["--start", &plans[0]]).unwrap();
    assert_eq!(
        (&done["outcome"], &done["started"]),
        (&json!("found"), &json!(true)),
        "{done}"
    );
    assert_eq!(done["untold"], json!([]));
    assert_eq!(done["verification"].as_array().unwrap().len(), 2);
    let shown = json!({ "case": place.case, "artifact": done["id"] });
    let record = place.weapon.http("evidence", &shown).unwrap().to_string();
    for word in [
        "sectors 0 to 15",
        "none, as ewfacquire 20140817 told",
        PROTECTED,
        "nobody wrote to it",
    ] {
        assert!(record.contains(word), "{word}: {record}");
    }
    let runs = place.view("runs");
    assert_eq!(runs.len(), 2);
    assert_eq!(
        (&runs[0]["id"], &runs[1]["inputs"]),
        (&done["run"], &json!(["a2", "a1"]))
    );
    assert!(
        runs[0]["tool"]
            .as_str()
            .unwrap()
            .ends_with("-t image stick"),
        "{runs:?}"
    );
    // The same medium once more: nothing that is there is written over.
    let again = place.start("stick");
    assert_eq!(again["outcome"], "found");
    assert_ne!(again["id"], done["id"]);
    assert_eq!(place.copies(), 0);
    assert!(!place.wrote().contains("media/stick"));
}

#[test]
fn what_changed_since_it_was_shown_is_not_started() {
    stand_ins();
    let place = place(
        "changed",
        &[("stick", medium("whole")), ("disk", medium("whole"))],
        "",
    );
    let plan = place.plan("stick", &[]).unwrap()["plan"]
        .as_str()
        .unwrap()
        .to_string();
    let start = ["--start", plan.as_str()];
    for (medium, more) in [
        ("disk", &[][..]),
        ("stick", &["--bytes", "512"]),
        ("stick", &["--offset", "512"]),
    ] {
        let why = place.plan(medium, &[more, &start].concat()).unwrap_err();
        assert!(why.contains("not what the plan showed"), "{why}");
    }
    let path = place.weapon.dir.join("media/stick");
    std::fs::write(&path, [medium("whole"), vec![0; 512]].concat()).unwrap();
    assert!(place
        .plan("stick", &start)
        .unwrap_err()
        .contains("not what the plan showed"));
    // A part that lies nowhere, one that is no whole sector, a file whose consistency nobody told, no source, and a
    // medium that the operator did not name.
    for (words, why) in [
        (
            place
                .words("stick")
                .into_iter()
                .chain(["--offset", "9216"])
                .collect(),
            "nothing or not enough",
        ),
        (
            place
                .words("stick")
                .into_iter()
                .chain(["--bytes", "5"])
                .collect(),
            "whole sectors",
        ),
        (
            place.words("stick")[..10].to_vec(),
            "has to say `consistency`",
        ),
        (place.words("none"), "there are stick, disk"),
        (
            [
                "case",
                "acquire",
                &place.case,
                "stick",
                "--source",
                " ",
                "--by",
                "ann",
                "--write-protection",
                "w",
                "--consistency",
                "c",
            ]
            .to_vec(),
            "`source` is empty",
        ),
    ] {
        let told = place.weapon.cli(&words).unwrap_err();
        assert!(told.contains(why), "{words:?}: {told}");
    }
    let part = place
        .plan("stick", &["--offset", "1024", "--bytes", "2048"])
        .unwrap();
    assert!(
        part["range"]
            .as_str()
            .unwrap()
            .starts_with("sectors 2 to 5 of"),
        "{part}"
    );
    let done = place.plan(
        "stick",
        &[
            "--offset",
            "1024",
            "--bytes",
            "2048",
            "--start",
            part["plan"].as_str().unwrap(),
        ],
    );
    assert_eq!(done.unwrap()["kind"], "logical_export");
    std::fs::remove_file(path).unwrap();
    assert!(place
        .plan("stick", &[])
        .unwrap_err()
        .contains("the medium `stick`: No such file"));
    assert_eq!(place.copies(), 0);
}

#[test]
fn a_start_that_ends_otherwise_leaves_no_image_and_says_which_end_it_was() {
    stand_ins();
    let ends = [
        ("cut", "cancelled", "stopped before it had read all"),
        ("killed", "cancelled", "stopped before it had read all"),
        ("full", "contract_failed", "Unable to acquire input."),
        (
            "refused",
            "contract_failed",
            "access denied to file: refused",
        ),
        ("silent", "contract_failed", "did not say that it read all"),
        ("grown", "contract_failed", "did not say that it read all"),
        ("other", "contract_failed", "the verification did not find"),
    ];
    let media: Vec<_> = ends
        .iter()
        .map(|(how, ..)| (*how, medium(how)))
        .chain([("errors", medium("errors"))])
        .collect();
    let place = place("ends", &media, "");
    for (n, (how, outcome, why)) in ends.iter().enumerate() {
        let done = place.start(how);
        assert_eq!(
            (&done["outcome"], &done["id"]),
            (&json!(outcome), &json!(null)),
            "{how}: {done}"
        );
        let limits = done["limits"].as_str().unwrap();
        assert!(
            limits.contains(why) && limits.contains("Nothing was taken"),
            "{how}: {limits}"
        );
        let runs = place.view("runs");
        assert_eq!((runs.len(), &runs[n]["outcome"]), (n + 1, &json!(outcome)));
        assert_eq!(
            (place.view("artifacts").len(), place.copies()),
            (0, 0),
            "{how}"
        );
    }
    // What could not be read is told, and the rest is an image.
    let done = place.start("errors");
    assert_eq!(done["outcome"], "partial", "{done}");
    let shown = json!({ "case": place.case, "artifact": done["id"] });
    let record = place.weapon.http("evidence", &shown).unwrap().to_string();
    assert!(record.contains("could not read sectors 2 to 3"), "{record}");
    assert!(!place.wrote().contains("/media/"));
}

#[test]
fn a_medium_that_the_user_may_not_read_is_told_as_that() {
    stand_ins();
    let place = place("denied", &[("stick", medium("whole"))], "");
    let path = place.weapon.dir.join("media/stick");
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o000)).unwrap();
    if std::fs::File::open(&path).is_ok() {
        return; // root reads it all the same
    }
    let plan = place.plan("stick", &[]).unwrap();
    assert_eq!(
        (&plan["outcome"], &plan["plan"]),
        (&json!("denied"), &json!(null)),
        "{plan}"
    );
    assert!(plan["limits"]
        .as_str()
        .unwrap()
        .contains("takes no higher right"));
    assert!(place.view("runs").is_empty());
    let done = place.plan("stick", &["--start", "x"]).unwrap();
    assert_eq!(
        (&done["outcome"], &done["id"]),
        (&json!("denied"), &json!(null)),
        "{done}"
    );
    assert_eq!(place.view("runs")[0]["outcome"], "denied");
}

/// Ctrl-C and a terminal that closes end it alike, but for a weapon that was told to stay when its terminal closes.
#[test]
fn a_person_stops_it_and_nothing_of_it_is_an_image() {
    let mut all = vec![("-INT", Terminal::Open), ("-INT", Terminal::Closed)];
    // A test that was itself started to outlive its terminal hands that on.
    let heard = Command::new("/bin/sh")
        .args(["-c", "kill -HUP $$"])
        .status();
    match heard.unwrap().success() {
        true => println!("SIGHUP is ignored here, so a terminal that closes is not tested"),
        false => all.push(("-HUP", Terminal::Open)),
    }
    for (signal, terminal) in all {
        stopped_by(signal, terminal);
    }
}

/// What weapon was started in, and what became of it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Terminal {
    Open,
    /// It was told to stay, as by `nohup`, and nobody reads its words any more.
    Closed,
}

/// An acquisition that runs and was told once how far it is.
fn begun(place: &Place, terminal: Terminal) -> std::process::Child {
    let plan = place.plan("stick", &[]).unwrap()["plan"]
        .as_str()
        .unwrap()
        .to_string();
    let mut command = Weapon::command(&place.weapon.config);
    command.args(place.words("stick")).args(["--start", &plan]);
    let mut command = match terminal {
        Terminal::Open => command,
        Terminal::Closed => {
            // As `nohup` does it.
            let mut shell = Command::new("/bin/sh");
            shell.args(["-c", "trap '' HUP; exec \"$@\"", "sh"]);
            shell.arg(command.get_program()).args(command.get_args());
            shell.current_dir(&place.weapon.dir);
            shell
        }
    };
    let child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    while place.copies() == 0 {
        assert!(Instant::now() < until, "it did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    child
}

fn tell(signal: &str, pid: u32) -> bool {
    let told = Command::new("/bin/kill")
        .args([signal, &pid.to_string()])
        .stderr(Stdio::null())
        .status();
    told.unwrap().success()
}

/// Wait for its end, and end it when it has none.
fn ended(mut child: std::process::Child) -> std::process::Output {
    let until = Instant::now() + Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > until {
            child.kill().unwrap();
            panic!("it did not end");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().unwrap()
}

fn stopped_by(signal: &str, terminal: Terminal) {
    let dir = stand_ins();
    let _ = std::fs::remove_file(dir.join("closed"));
    let place = place(
        &format!("stopped{signal}-{terminal:?}"),
        &[("stick", medium("slow"))],
        "",
    );
    let mut child = begun(&place, terminal);
    if terminal == Terminal::Closed {
        drop(child.stderr.take());
        assert!(tell("-HUP", child.id()));
    }
    // Long enough to be told once how far it is.
    std::thread::sleep(Duration::from_secs(4));
    assert!(child.try_wait().unwrap().is_none(), "it did not stay");
    assert!(tell(signal, child.id()));
    let out = ended(child);
    let (said, done) = (
        String::from_utf8_lossy(&out.stderr),
        serde_json::from_slice::<Value>(&out.stdout),
    );
    let done = done.unwrap_or_else(|e| panic!("{e}: {said}"));
    assert_eq!(
        (&done["outcome"], &done["id"]),
        (&json!("cancelled"), &json!(null)),
        "{done}"
    );
    assert!(
        done["limits"]
            .as_str()
            .unwrap()
            .contains("bytes that were written are deleted"),
        "{done}"
    );
    assert_eq!(
        said.contains("bytes written of at most 8192"),
        terminal == Terminal::Open,
        "{said}"
    );
    assert!(
        dir.join("closed").exists(),
        "the program was not asked to end"
    );
    assert_eq!((place.view("artifacts").len(), place.copies()), (0, 0));
    assert_eq!(place.view("runs")[0]["outcome"], "cancelled");
}

/// A program that hangs is asked to end and then waited for. Who does not want to wait says so again.
#[test]
fn a_second_signal_ends_weapon_at_once_and_what_it_started() {
    let dir = stand_ins();
    let place = place("twice", &[("stick", medium("deaf"))], "");
    let child = begun(&place, Terminal::Open);
    let until = Instant::now() + Duration::from_secs(60);
    let program = loop {
        let said = std::fs::read_to_string(dir.join("deaf")).unwrap_or_default();
        match said.trim().parse::<u32>() {
            Ok(pid) => break pid,
            Err(_) => assert!(Instant::now() < until, "it did not start"),
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(tell("-INT", child.id()));
    std::thread::sleep(Duration::from_millis(300));
    assert!(tell("-INT", child.id()));
    assert_eq!(ended(child).status.code(), Some(130));
    while tell("-0", program) {
        assert!(Instant::now() < until, "the program goes on without weapon");
        std::thread::sleep(Duration::from_millis(50));
    }
    // What it left goes when the cases are next opened.
    assert!(place.view("runs").is_empty() && place.copies() == 0);
}

#[test]
fn an_agent_with_a_token_of_its_own_starts_nothing_at_the_command_line() {
    stand_ins();
    let (ann, agent) = ("a".repeat(32), "b".repeat(32));
    let who = "[[principal]]\nid = 'ann'\nkind = 'person'\ntoken_env = 'WEAPON_TEST_ANN'\n\
        [[principal]]\nid = 'helper'\nkind = 'agent'\nfor = 'ann'\ntoken_env = 'WEAPON_TEST_HELPER'\n";
    let place = place("agent", &[("stick", medium("whole"))], who);
    let plan = place.plan("stick", &[]).unwrap()["plan"]
        .as_str()
        .unwrap()
        .to_string();
    let as_who = |token: &str| {
        let mut command = Weapon::command(&place.weapon.config);
        command.args(place.words("stick")).args(["--start", &plan]);
        command
            .env("WEAPON_TEST_ANN", &ann)
            .env("WEAPON_TEST_HELPER", &agent)
            .env("WEAPON_TOKEN", token);
        command.output().unwrap()
    };
    let out = as_who(&agent);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && said.contains("only when a person starts it"),
        "{said}"
    );
    assert!(as_who(&ann).status.success());
}

fn openpgp(how: &str) -> Vec<u8> {
    [&[0x8c, 0x0d, 4][..], format!("how={how}\n").as_bytes()].concat()
}

fn pdf(how: &str) -> Vec<u8> {
    format!("%PDF-1.7\nhow={how}\n").into_bytes()
}

#[test]
fn a_file_is_opened_with_a_named_key_through_every_door_and_the_key_is_written_nowhere() {
    stand_ins();
    let place = place("open", &[], "");
    let mut seen = String::new();
    let right = "the owner gave it to us in writing";
    for (name, bytes, content, shows) in [
        ("mail.txt.gpg", openpgp("good"), "mail.txt", true),
        ("contract.pdf", pdf("good"), "contract.pdf", false),
    ] {
        let artifact = place.add(name, &bytes);
        let input = json!({ "case": place.case, "artifact": artifact, "key": "archive", "by": "ann", "right": right });
        let words = [
            "case",
            "decrypt",
            &place.case,
            artifact.as_str().unwrap(),
            "--key",
            "archive",
            "--by",
            "ann",
            "--right",
            right,
        ];
        for done in place.weapon.everywhere("open_encrypted", &input, &words) {
            let done = done.unwrap();
            assert_eq!(
                (&done["state"], &done["outcome"]),
                (&json!("opened"), &json!("found")),
                "{done}"
            );
            // The stand-in adds its arguments and its environment to the content.
            let file = Path::new(done["folder"].as_str().unwrap()).join(content);
            let opened = std::fs::read_to_string(file).unwrap();
            seen += opened.strip_prefix(CONTENT).unwrap();
            assert_eq!(
                done["files"],
                json!([{ "name": content, "sha256": hash(opened.as_bytes()), "bytes": opened.len() }])
            );
            assert_eq!(done["change_would_show"], shows);
            let limits = done["limits"].as_str().unwrap();
            assert_eq!(
                limits.contains("a change since it was encrypted would not be seen"),
                !shows,
                "{limits}"
            );
            assert!(!done.to_string().contains(KEY));
        }
    }
    let runs = place.view("runs");
    assert_eq!((runs.len(), place.copies()), (8, 8));
    assert!(
        runs[0]["scope"].as_str().unwrap().contains(right)
            && runs[0]["scope"].as_str().unwrap().contains("`archive`")
    );
    let entered: Vec<_> = place
        .view("custody")
        .into_iter()
        .filter(|s| s["what"] == "copied")
        .collect();
    assert_eq!(entered.len(), 8);
    assert!(entered[0]["handling"]["why"]
        .as_str()
        .unwrap()
        .contains(right));

    // Neither the key nor its hash stands in anything that weapon wrote, or that a program could see but by its input.
    let _ = place.open(&json!("a1"), "other");
    let wrote = place.wrote();
    let log = std::fs::read_to_string(place.weapon.dir.join("audit.jsonl")).unwrap();
    assert!(
        log.contains("\"key\":\"archive\"") && !log.contains(right),
        "{log}"
    );
    assert!(
        seen.contains("gpg --homedir . ") && seen.contains("qpdf --password-file=- --decrypt"),
        "{seen}"
    );
    for secret in [
        KEY,
        WRONG,
        &hash(KEY.as_bytes()),
        &hash(WRONG.as_bytes()),
        "WEAPON_TEST_KEY",
        "WEAPON_TEST_WRONG",
    ] {
        assert!(!wrote.contains(secret), "weapon wrote {secret}");
        assert!(!seen.contains(secret), "a program saw {secret}");
    }
}

#[test]
fn every_other_end_is_told_apart_and_nothing_of_it_is_kept() {
    stand_ins();
    let place = place("shut", &[], "");
    let mut n = 0;
    for (name, bytes, key, state, outcome) in [
        ("a.gpg", openpgp("good"), "other", "wrong_key", "denied"),
        ("b.gpg", openpgp("good"), "lost", "no_key", "invalid_input"),
        (
            "c.gpg",
            openpgp("changed"),
            "archive",
            "changed",
            "contract_failed",
        ),
        (
            "d.gpg",
            openpgp("cut"),
            "archive",
            "unreadable",
            "contract_failed",
        ),
        (
            "e.gpg",
            openpgp("no-check"),
            "archive",
            "unreadable",
            "contract_failed",
        ),
        (
            "f.gpg",
            openpgp("private-key"),
            "archive",
            "public_key",
            "invalid_input",
        ),
        (
            "g.asc",
            b"-----BEGIN PGP MESSAGE-----\nhow=signed-only\n".to_vec(),
            "archive",
            "not_encrypted",
            "invalid_input",
        ),
        ("h.pdf", pdf("good"), "other", "wrong_key", "denied"),
        (
            "i.pdf",
            pdf("plain"),
            "archive",
            "not_encrypted",
            "invalid_input",
        ),
        (
            "j.pdf",
            pdf("odd"),
            "archive",
            "unreadable",
            "contract_failed",
        ),
        (
            "k.pdf",
            pdf("dead"),
            "archive",
            "unreadable",
            "contract_failed",
        ),
        (
            "q.pdf",
            pdf("prints"),
            "archive",
            "unreadable",
            "contract_failed",
        ),
        (
            "l.pdf",
            pdf("mended"),
            "archive",
            "unreadable",
            "contract_failed",
        ),
        (
            "o.gpg",
            openpgp("two-messages"),
            "archive",
            "several",
            "invalid_input",
        ),
        (
            "p.gpg",
            openpgp("two-messages-other"),
            "archive",
            "several",
            "invalid_input",
        ),
        // It tells more than is read of it, and the word that it is encrypted may be in the rest.
        (
            "n.gpg",
            openpgp("many"),
            "archive",
            "unreadable",
            "contract_failed",
        ),
        (
            "m.zip",
            b"PK\x03\x04 how=x".to_vec(),
            "archive",
            "not_known",
            "invalid_input",
        ),
    ] {
        let artifact = place.add(name, &bytes);
        let done = place.open(&artifact, key).unwrap();
        assert_eq!(
            (&done["state"], &done["outcome"]),
            (&json!(state), &json!(outcome)),
            "{name}: {done}"
        );
        assert_eq!(
            (&done["folder"], &done["files"], &done["id"]),
            (&json!(null), &json!([]), &json!(null))
        );
        // The password that only the owner needs is no fault of the file.
        let owner = name.ends_with(".pdf") && state == "wrong_key";
        let limits = done["limits"].as_str().unwrap();
        assert_eq!(limits.contains("for their owner alone"), owner, "{limits}");
        // How the program ended, and its first words for people. They are no part of the judgement.
        let says = match name {
            "a.gpg" => "`gpg` ended with code 2 and said: gpg: ",
            "h.pdf" => "`qpdf` ended with code 0 and said nothing",
            "j.pdf" => "`qpdf` ended with code 2 and said: [1mdamaged",
            "k.pdf" => "`qpdf` ended by a signal and said nothing",
            "l.pdf" => "`qpdf` ended with code 3 and said: operation succeeded with warnings",
            "q.pdf" => "`qpdf` ended with code 5 and said something that holds the key",
            _ => "",
        };
        assert!(limits.contains(says), "{name}: {limits}");
        assert!(!done.to_string().contains(KEY), "{name}");
        n += 1;
        let runs = place.view("runs");
        assert!(runs[n - 1]["limits"].as_str().unwrap().contains(says));
        assert_eq!(
            (runs.len(), &runs[n - 1]["outcome"]),
            (n, &json!(outcome)),
            "{name}"
        );
        assert_eq!(place.copies(), 0, "{name}");
    }
    assert!(!place.view("custody").iter().any(|s| s["what"] == "copied"));
    let why = place.open(&json!("a1"), "nobody").unwrap_err();
    assert!(
        why.contains("no key with that name; there are archive, other, lost")
            && !why.contains("nobody"),
        "{why}"
    );
    // Somebody writes the key itself where its name belongs. No door repeats it, and the log does not hold it.
    let input =
        json!({ "case": place.case, "artifact": "a1", "key": KEY, "by": "ann", "right": "r" });
    let words = [
        "case",
        "decrypt",
        &place.case,
        "a1",
        "--key",
        KEY,
        "--by",
        "ann",
        "--right",
        "r",
    ];
    for told in place.weapon.everywhere("open_encrypted", &input, &words) {
        let why = told.unwrap_err();
        assert!(
            why.contains("no key with that name") && !why.contains(KEY),
            "{why}"
        );
    }
    let wrote = place.wrote();
    assert!(!wrote.contains(KEY) && !wrote.contains(&hash(KEY.as_bytes())));
    for (by, right) in [(" ", "r"), ("ann", "")] {
        let input = json!({ "case": place.case, "artifact": "a1", "key": "archive", "by": by, "right": right });
        assert!(place
            .weapon
            .http("open_encrypted", &input)
            .unwrap_err()
            .contains("is empty"));
    }
    // Somebody asks and goes away while the program still runs.
    for (name, bytes) in [("slow.gpg", openpgp("slow")), ("slow.pdf", pdf("hangs"))] {
        let artifact = place.add(name, &bytes);
        let input = json!({ "case": place.case, "artifact": artifact, "key": "archive", "by": "ann", "right": "r" });
        let asked = ureq::post(&format!("{}/open_encrypted", place.weapon.url))
            .set("authorization", "Bearer local");
        assert!(asked
            .timeout(Duration::from_secs(3))
            .send_json(input)
            .is_err());
        let until = Instant::now() + Duration::from_secs(30);
        n += 1;
        while place.view("runs").len() < n || place.copies() > 0 {
            assert!(Instant::now() < until, "{:?}", place.view("runs").last());
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(place.view("runs")[n - 1]["outcome"], "cancelled");
    }
}

/// The words of a message that its sender chose, one that opens with either of two keys, and one for hundreds of people.
#[test]
fn a_right_key_opens_whatever_the_message_says_of_itself() {
    stand_ins();
    let place = place("says", &[], "");
    for how in ["named", "two-keys", "some"] {
        let artifact = place.add(&format!("{how}.gpg"), &openpgp(how));
        let done = place.open(&artifact, "archive").unwrap();
        assert_eq!(done["state"], "opened", "{how}: {done}");
    }
}

#[test]
fn a_content_that_is_larger_than_the_operator_allows_is_not_kept() {
    stand_ins();
    let place = place("bound", &[], "most_opened = 10\n");
    for (name, bytes) in [("a.gpg", openpgp("good")), ("b.pdf", pdf("good"))] {
        let artifact = place.add(name, &bytes);
        let done = place.open(&artifact, "archive").unwrap();
        assert_eq!(
            (&done["outcome"], &done["folder"]),
            (&json!("limit_exceeded"), &json!(null)),
            "{done}"
        );
        assert!(
            done["limits"]
                .as_str()
                .unwrap()
                .contains("larger than the 10 bytes"),
            "{done}"
        );
        assert_eq!(place.copies(), 0);
    }
}

/// A command of a caller may run weapon itself, and that is no person.
#[test]
fn a_command_of_a_caller_carries_the_mark_of_weapon() {
    let open = "exec_token = 'exec-token-of-thirty-two-letters'\n[modes]\nexec = true\n";
    let dir = std::env::temp_dir().join(format!("weapon-taking-mark-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("tree")).unwrap();
    std::fs::write(
        dir.join("weapon.toml"),
        format!("audit_log = 'audit.jsonl'\nroot = 'tree'\n{open}"),
    )
    .unwrap();
    std::fs::write(dir.join("mark.rhai"), "sh(\"echo mark=$WEAPON_CHILD\")").unwrap();
    let out = Weapon::command(&dir.join("weapon.toml"))
        .args(["rhai", "mark.rhai"])
        .output()
        .unwrap();
    let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    assert!(said.contains("mark=1"), "{said}");
    std::fs::remove_dir_all(dir).unwrap();
}

/// A constructed disk that does not compress.
fn disk() -> Vec<u8> {
    let mut n = 1u32;
    let next = |_| {
        n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (n >> 24) as u8
    };
    (0..4 << 20).map(next).collect()
}

#[test]
#[ignore = "it asks the real ewfacquire, ewfverify and ewfexport"]
fn the_real_ewfacquire_reads_what_the_test_made_and_a_cut_one_is_no_image() {
    keys();
    let disk = disk();
    let place = place("real-image", &[("stick", disk.clone())], "");
    // It has a length and hardly any content, so it takes no room and a while to read.
    let long = place.weapon.dir.join("media/long");
    std::fs::File::create(&long)
        .unwrap()
        .set_len(64 << 30)
        .unwrap();
    let config = std::fs::read_to_string(&place.weapon.config).unwrap();
    let more = format!("[[medium]]\nname = 'long'\npath = '{}'\n", long.display());
    std::fs::write(&place.weapon.config, [config, more].concat()).unwrap();

    let done = place.start("stick");
    assert_eq!(
        (&done["outcome"], &done["content_sha256"]),
        (&json!("found"), &json!(hash(&disk))),
        "{done}"
    );
    let input = json!({ "case": place.case, "artifact": done["id"], "by": "ann", "why": "w" });
    let copy = place.weapon.http("working_copy", &input).unwrap();
    assert_eq!(copy["files"][0]["sha256"], hash(&disk), "{copy}");
    let part = ["--offset", "1048576", "--bytes", "524288"];
    let plan = place.plan("stick", &part).unwrap()["plan"]
        .as_str()
        .unwrap()
        .to_string();
    let done = place
        .plan("stick", &[&part[..], &["--start", &plan]].concat())
        .unwrap();
    assert_eq!(
        done["content_sha256"],
        hash(&disk[1 << 20..(1 << 20) + (1 << 19)]),
        "{done}"
    );

    let plan = place.plan("long", &[]).unwrap();
    if plan["enough"] != true {
        // The plan asks for room for all of it, as if nothing compressed. Then a part is enough.
        println!("there is no room for 64 GiB here, so 4 GiB are read");
    }
    let most = ["68719476736", "4294967296"][usize::from(plan["enough"] != true)];
    let plan = place.plan("long", &["--bytes", most]).unwrap()["plan"]
        .as_str()
        .unwrap()
        .to_string();
    let mut command = Weapon::command(&place.weapon.config);
    command
        .args(place.words("long"))
        .args(["--bytes", most, "--start", &plan]);
    let child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let copies = place.weapon.dir.join("audit.jsonl.copies");
    let writes = || {
        let all = std::fs::read_dir(&copies).into_iter().flatten().flatten();
        all.filter(|f| f.file_name().to_string_lossy().starts_with('.'))
            .any(|f| f.path().join("image.E01").exists())
    };
    let until = Instant::now() + Duration::from_secs(60);
    while !writes() {
        assert!(Instant::now() < until, "it wrote nothing");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(Command::new("/bin/kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap()
        .success());
    let out = child.wait_with_output().unwrap();
    let done: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    assert_eq!(
        (&done["outcome"], &done["id"]),
        (&json!("cancelled"), &json!(null)),
        "{done}"
    );
    assert!(!writes(), "what it wrote is still there");
}

/// A file that the real gpg encrypts with a passphrase, in a home of its own.
fn encrypted(dir: &Path, name: &str, content: &[u8], more: &[&str]) -> Vec<u8> {
    let home = dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::set_permissions(&home, PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::write(dir.join(name), content).unwrap();
    let mut made = Command::new("gpg");
    made.args([
        "--homedir",
        "home",
        "--no-options",
        "--batch",
        "--pinentry-mode",
        "loopback",
        "--passphrase-fd",
        "0",
    ]);
    made.args(more)
        .args(["-o", "-", "-c", name])
        .current_dir(dir);
    made.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut made = made.spawn().unwrap();
    made.stdin
        .take()
        .unwrap()
        .write_all(KEY.as_bytes())
        .unwrap();
    let out = made.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

#[test]
#[ignore = "it asks the real gpg and qpdf"]
fn the_real_gpg_and_qpdf_open_what_the_test_encrypted_and_nothing_that_was_changed() {
    keys();
    let place = place("real-open", &[], "most_opened = 1000000\n");
    // The socket of gpg's helper needs a short path.
    let dir = PathBuf::from(format!("/tmp/weapon-gpg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let content = &disk()[..300_000];
    let good = encrypted(&dir, "mail.txt", content, &["-z", "0"]);
    let armored = encrypted(&dir, "letter.txt", b"a constructed letter\n", &["-a"]);
    // The name inside looks like the word of a wrong key.
    let named = encrypted(
        &dir,
        "named.txt",
        b"a name\n",
        &["--set-filename", "x_BAD_PASSPHRASE"],
    );
    let zeros = encrypted(
        &dir,
        "zeros",
        &vec![0; 2 << 20],
        &["-z", "9", "--compress-algo", "bzip2"],
    );
    assert!(zeros.len() < 1000, "{}", zeros.len());
    let _ = Command::new("gpgconf")
        .args(["--homedir", "home", "--kill", "all"])
        .current_dir(&dir)
        .status();
    let changed = |at: usize, all: &[u8]| {
        let mut all = all.to_vec();
        all[at] ^= 1;
        all
    };
    let own = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/documents/constructed.pdf");
    let locked = |name: &str, bits: &str| {
        let to = dir.join(name);
        let mut made = Command::new("qpdf");
        made.args(["--allow-weak-crypto", "--encrypt", KEY, "owner", bits, "--"])
            .arg(&own)
            .arg(&to);
        assert!(made.status().unwrap().success());
        std::fs::read(to).unwrap()
    };
    let (pdf, old) = (locked("new.pdf", "256"), locked("old.pdf", "40"));
    let stream = |all: &[u8]| all.windows(7).position(|w| w == b"stream\n").unwrap() + 27;
    for (name, bytes, key, state) in [
        ("mail.gpg", good.clone(), "archive", "opened"),
        (
            "two.gpg",
            [&named[..], &good].concat(),
            "archive",
            "several",
        ),
        ("letter.asc", armored, "archive", "opened"),
        ("named.gpg", named.clone(), "archive", "opened"),
        ("zeros.gpg", zeros, "archive", "limit_exceeded"),
        ("wrong.gpg", good.clone(), "other", "wrong_key"),
        (
            "changed.gpg",
            changed(good.len() - 100, &good),
            "archive",
            "changed",
        ),
        (
            "cut.gpg",
            good[..good.len() / 2].to_vec(),
            "archive",
            "unreadable",
        ),
        ("new.pdf", pdf.clone(), "archive", "opened"),
        ("old.pdf", old, "archive", "opened"),
        ("wrong.pdf", pdf.clone(), "other", "wrong_key"),
        (
            "plain.pdf",
            std::fs::read(&own).unwrap(),
            "archive",
            "not_encrypted",
        ),
        (
            "changed.pdf",
            changed(stream(&pdf), &pdf),
            "archive",
            "unreadable",
        ),
        (
            "cut.pdf",
            pdf[..pdf.len() * 6 / 10].to_vec(),
            "archive",
            "unreadable",
        ),
    ] {
        let artifact = place.add(name, &bytes);
        let before = place.copies();
        let done = place.open(&artifact, key).unwrap();
        assert_eq!(done["state"], state, "{name}: {done}");
        assert_eq!(
            place.copies() - before,
            usize::from(state == "opened"),
            "{name}"
        );
        if name == "mail.gpg" {
            assert_eq!(done["files"][0]["sha256"], hash(content), "{done}");
        }
        if name == "new.pdf" {
            let file = Path::new(done["folder"].as_str().unwrap()).join("new.pdf");
            let text = Command::new("pdftotext")
                .arg(file)
                .arg("-")
                .output()
                .unwrap();
            assert!(text.status.success() && !text.stdout.trim_ascii().is_empty());
        }
    }
    assert!(!place.wrote().contains(KEY));
    std::fs::remove_dir_all(dir).unwrap();
}
