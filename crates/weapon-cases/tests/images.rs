//! Images and recordings that are too large to be held: they are copied in and out of a case by pieces. All files
//! are made here.

use std::cell::Cell;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::json;
use weapon_cases::acquisition::{self, Acquisition, Given, Kind, Segment, FORM};
use weapon_cases::image::Agrees;
use weapon_cases::intake::{sweep, Aside, Folder, Found, Raw, Taken, MOST_TAKEN};
use weapon_cases::store::MOST_BYTES;
use weapon_cases::{Act, Case, Cases, Handling, Outcome, Run};

struct Place {
    dir: PathBuf,
    cases: Cases,
    case: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn place(name: &str) -> Place {
    let dir = std::env::temp_dir().join(format!("weapon-images-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("intake")).unwrap();
    let cases = Cases::new(dir.join("cases"));
    let opened = json!({ "title": "t", "question": "q", "client": "c", "synthetic": true });
    let case = cases
        .open(serde_json::from_value(opened).unwrap(), "test")
        .unwrap()
        .id;
    Place { dir, cases, case }
}

fn record(segments: Vec<Segment>) -> (Acquisition, Option<Run>) {
    let given = Given {
        kind: Kind::HandedOver,
        by: "ann".into(),
        facts: Default::default(),
        reference: None,
    };
    let record = Acquisition {
        form: FORM.into(),
        untold: given.untold(),
        given,
        segments,
        missing: Vec::new(),
        vouched_from: "2026-01-01T00:00:00Z".into(),
        compared: Agrees::NotGiven,
        run: None,
    };
    (record, None)
}

/// The same with the run that made the files.
fn with_a_run(segments: Vec<Segment>) -> (Acquisition, Option<Run>) {
    let run = Run {
        id: String::new(),
        tool: "ewfacquire".into(),
        version: "1".into(),
        inputs: Vec::new(),
        outcome: Outcome::Found,
        code: Some(0),
        began: "2026-01-01T00:00:00Z".into(),
        ended: "2026-01-01T00:00:01Z".into(),
        scope: "a medium".into(),
        limits: String::new(),
        by: None,
    };
    (record(segments).0, Some(run))
}

impl Place {
    fn file(&self, name: &str) -> PathBuf {
        self.dir.join("intake").join(name)
    }

    fn put(&self, name: &str, bytes: &[u8]) -> Found {
        std::fs::write(self.file(name), bytes).unwrap();
        self.open(name).unwrap()
    }

    fn open(&self, name: &str) -> Result<Found, String> {
        Folder::open(&self.dir.join("intake")).unwrap().file(name)
    }

    fn take(&self, files: &[Found], stop: &dyn Fn() -> bool) -> Result<Taken, String> {
        self.cases.take(
            &self.case,
            files,
            ("the client", None),
            record,
            "test",
            stop,
        )
    }

    fn now(&self) -> Case {
        self.cases.read(&self.case).unwrap()
    }

    fn objects(&self) -> PathBuf {
        self.dir.join("cases").join(&self.case).join("objects")
    }
}

fn names(folder: &Path) -> Vec<String> {
    let all = std::fs::read_dir(folder).unwrap().flatten();
    let mut all: Vec<_> = all.map(|e| e.file_name().into_string().unwrap()).collect();
    all.sort();
    all
}

#[test]
fn an_acquisition_is_its_files_and_then_its_record() {
    let place = place("takes");
    let files = [
        place.put("disk.E01", &[1; 3000]),
        place.put("disk.E02", &[2; 9]),
    ];
    let taken = place.take(&files, &|| false).unwrap();
    let case = place.now();
    let kept: Vec<_> = case
        .artifacts
        .iter()
        .map(|a| (a.id.as_str(), a.name.as_str(), a.bytes))
        .collect();
    assert_eq!(kept[..2], [("a1", "disk.E01", 3000), ("a2", "disk.E02", 9)]);
    assert_eq!((kept[2].0, kept[2].1), ("a3", "disk.E01.acquisition.json"));
    assert_eq!(
        (taken.id.as_str(), &taken.sha256),
        ("a3", &case.artifacts[2].sha256)
    );
    let read = acquisition::read(
        &case.artifacts[2].media,
        &place.cases.bytes(&case, "a3").unwrap(),
    )
    .unwrap();
    assert_eq!(read.segments, taken.record.segments);
    assert_eq!(read.segments[1].sha256, case.artifacts[1].sha256);
    // The same files again are the same artifacts, and nothing without a name is left.
    let again = place.take(
        &[
            place.open("disk.E01").unwrap(),
            place.open("disk.E02").unwrap(),
        ],
        &|| false,
    );
    assert_eq!(again.unwrap().record.segments, taken.record.segments);
    assert_eq!(names(&place.objects()).len(), 3);
    // The same bytes under another name are another artifact, and an export holds them once.
    let twin = place.take(&[place.put("twin.raw", &[2; 9])], &|| false);
    assert_eq!(twin.unwrap().record.segments[0].artifact, "a4");
    let export = place.cases.export(&place.now(), &Default::default());
    assert_eq!(names(&export.unwrap().join("objects")).len(), 4);
}

#[test]
fn only_a_plain_file_of_the_folder_is_taken() {
    let place = place("plain");
    std::fs::write(place.dir.join("secret"), "nobody may read this").unwrap();
    symlink(place.dir.join("secret"), place.file("link.raw")).unwrap();
    std::fs::create_dir(place.file("folder")).unwrap();
    std::fs::write(place.file("empty"), "").unwrap();
    for (name, why) in [
        ("../secret", "plain name"),
        ("/etc/passwd", "plain name"),
        (".", "plain name"),
        ("", "plain name"),
        ("a\nb", "plain name"),
        ("link.raw", "`link.raw` in the intake folder"),
        ("folder", "no file"),
        ("empty", "an empty one"),
        ("none", "No such file"),
    ] {
        let told = place.open(name).err().unwrap();
        assert!(told.contains(why), "{name}: {told}");
    }
    let folder = Folder::open(&place.dir.join("intake")).unwrap();
    std::fs::write(place.file(".hidden"), "x").unwrap();
    let mut all = folder.names().unwrap();
    all.sort();
    assert_eq!(all, ["empty", "folder", "link.raw"]);
    assert!(Folder::open(&place.dir.join("none"))
        .err()
        .unwrap()
        .contains("the intake folder"));
    std::fs::remove_dir_all(place.dir.join("intake")).unwrap();
    assert!(folder.names().is_err());
}

#[test]
fn nothing_partial_gets_a_name() {
    let place = place("partial");
    let long = vec![7; 3 << 20];
    // Nobody waits after the second piece.
    let asked = Cell::new(0);
    let late = || asked.replace(asked.get() + 1) == 2;
    let why = place
        .take(&[place.put("a.raw", &long)], &late)
        .err()
        .unwrap();
    assert!(why.contains("`a.raw` was not taken over: stopped"), "{why}");
    // Somebody writes into it meanwhile.
    let file = place.file("a.raw");
    let set = || {
        std::fs::write(&file, b"another").unwrap();
        false
    };
    let why = place
        .take(&[place.put("a.raw", &long)], &set)
        .err()
        .unwrap();
    assert!(why.contains("changed while it was copied"), "{why}");

    assert!(names(&place.objects()).is_empty() && place.now().artifacts.is_empty());
}

#[test]
fn a_run_is_entered_when_the_case_holds_what_it_made() {
    let place = place("run");
    let take = |files: &[Found], stop: &dyn Fn() -> bool| {
        let from = ("the client", None);
        place
            .cases
            .take(&place.case, files, from, with_a_run, "test", stop)
    };
    let files = [place.put("image.E01", &[1; 3000])];
    assert!(take(&files, &|| true).is_err());
    let now = place.now();
    assert!(now.runs.is_empty() && now.artifacts.is_empty());
    let taken = take(&files, &|| false).unwrap();
    let now = place.now();
    assert_eq!((now.runs.len(), now.runs[0].id.as_str()), (1, "x1"));
    assert_eq!(taken.record.run.as_deref(), Some("x1"));
    let kept = place.cases.bytes(&now, &taken.id).unwrap();
    assert!(String::from_utf8(kept).unwrap().contains("\"run\": \"x1\""));
}

/// The record comes last, and something lies where it belongs. Then the case holds neither the image nor its run.
#[test]
fn a_record_that_cannot_be_written_leaves_nothing_in_the_case() {
    let take = |place: &Place| {
        let files = [place.put("image.E01", &[1; 3000])];
        let (from, stop) = (("the client", None), || false);
        place
            .cases
            .take(&place.case, &files, from, with_a_run, "test", &stop)
    };
    // It is the same record in every new case.
    let sha256 = take(&place("record")).unwrap().sha256;
    let place = place("no-record");
    std::fs::create_dir_all(place.objects().join(&sha256).join("full")).unwrap();
    let told = take(&place).err().unwrap();
    assert!(told.contains("the record was not written"), "{told}");
    let now = place.now();
    assert_eq!((now.artifacts.len(), now.runs.len()), (0, 0));
    assert_eq!(names(&place.objects()), [sha256.as_str()]);
    std::fs::remove_dir_all(place.objects().join(&sha256)).unwrap();
    assert_eq!(take(&place).unwrap().id, "a2");
}

#[test]
fn a_folder_behind_a_link_is_swept_and_held_as_any_other() {
    let place = place("linked");
    let (far, root) = (place.dir.join("far"), place.dir.join("copies"));
    symlink(&far, &root).unwrap();
    assert!(Aside::new(&root).is_err(), "the link leads nowhere");
    std::fs::create_dir(&far).unwrap();
    let left = far.join(".take-0123456789abcdef");
    std::fs::create_dir(&left).unwrap();
    let used = Aside::new(&root).unwrap();
    assert!(!left.exists() && used.path().starts_with(far.canonicalize().unwrap()));
    std::fs::create_dir(&left).unwrap();
    sweep(&root);
    assert!(!left.exists() && used.path().is_dir());
}

#[test]
fn a_content_larger_than_allowed_is_not_kept() {
    let place = place("most");
    let raw = |name: &str| Raw::new(&place.dir.join(name), "").unwrap().at_most(10);
    let mut fits = raw("fits");
    fits.write_all(&[1; 10]).unwrap();
    assert_eq!(fits.end().unwrap().1, 10);
    let mut long = raw("long");
    long.write_all(&[1; 10]).unwrap();
    let why = long.write_all(&[1]).unwrap_err().to_string();
    assert!(why.contains("larger than the 10 bytes"), "{why}");
}

#[test]
fn what_does_not_fit_is_not_begun() {
    let place = place("fits");
    for (bytes, why) in [(MOST_TAKEN + 1, "at most"), (MOST_TAKEN, "are free")] {
        // A file with a length and no content, so it takes no room here.
        let file = std::fs::File::create(place.file("huge.raw")).unwrap();
        file.set_len(bytes).unwrap();
        let told = place
            .take(&[place.open("huge.raw").unwrap()], &|| true)
            .err()
            .unwrap();
        assert!(told.contains(why) || told.contains("stopped"), "{told}");
    }
    assert!(names(&place.objects()).is_empty() && place.now().artifacts.is_empty());
}

#[test]
fn an_artifact_of_any_size_is_read_by_pieces() {
    let place = place("large");
    let file = std::fs::File::create(place.file("large.raw")).unwrap();
    file.set_len(MOST_BYTES + 1).unwrap();
    place
        .take(&[place.open("large.raw").unwrap()], &|| false)
        .unwrap();
    let case = place.now();
    let why = place.cases.bytes(&case, "a1").unwrap_err();
    assert!(why.contains("make a working copy"), "{why}");
    // It can be cited as a whole, and verified, and exported.
    let cite = |text: &str| weapon_cases::cite::Cite::try_from(text.to_string()).unwrap();
    assert_eq!(place.cases.excerpt(&case, &cite("a1")), Ok(None));
    assert!(place.cases.excerpt(&case, &cite("a1#L1")).is_err());
    let verified = json!({ "act": Act::Verified, "by": "ann", "why": "before the export" });
    let verified: Handling = serde_json::from_value(verified).unwrap();
    place
        .cases
        .handle(&place.case, verified.clone(), "test")
        .unwrap();
    let export = place
        .cases
        .export(&place.now(), &Default::default())
        .unwrap();
    let told = weapon_verify::verify(&export, &weapon_verify::Reference::default());
    assert_ne!(told.verdict(), weapon_verify::Verdict::Broken);
    let (first, last) = place.cases.edges(&case, "a1", 8, 76).unwrap();
    assert_eq!((first.len(), last.len()), (8, 76));

    // One that was changed in the case is found by each of them, and no copy of it stays.
    let object = place.objects().join(&case.artifacts[0].sha256);
    std::fs::write(&object, "changed").unwrap();
    let to = place.dir.join("copy");
    for why in [
        place.cases.intact(&case, "a1").unwrap_err(),
        place.cases.copy(&case, "a1", &to, &|| false).unwrap_err(),
        place
            .cases
            .handle(&place.case, verified, "test")
            .unwrap_err(),
    ] {
        assert!(why.contains("not what was put in"), "{why}");
    }
    assert!(!to.exists());
    std::fs::remove_file(&object).unwrap();
    std::fs::create_dir(&object).unwrap();
    assert!(place
        .cases
        .intact(&case, "a1")
        .unwrap_err()
        .contains("not a file"));
}

#[test]
fn a_content_is_what_a_program_wrote_without_its_own_words() {
    let place = place("raw");
    const END: &str = "ewfexport: SUCCESS\n";
    for (n, (text, content)) in [
        ("the contentewfexport: SUCCESS\n", "the content"),
        ("ewfexport: SUCCESS\n", ""),
        (
            "the contentewfexport: FAILURE\n",
            "the contentewfexport: FAILURE\n",
        ),
        ("the cont", "the cont"),
        ("", ""),
    ]
    .into_iter()
    .enumerate()
    {
        for piece in [1, 7, 100] {
            let path = place.dir.join(format!("raw-{n}-{piece}"));
            let mut raw = Raw::new(&path, END).unwrap();
            let pieces = text.as_bytes().chunks(piece);
            pieces.for_each(|p| raw.write_all(p).unwrap());
            raw.flush().unwrap();
            let (sha256, bytes) = raw.end().unwrap();
            let kept = std::fs::read(&path).unwrap();
            assert_eq!(kept, content.as_bytes());
            assert_eq!(bytes, kept.len() as u64);
            assert_eq!(sha256, weapon_cases::journal::hash(&kept));
            assert!(
                Raw::new(&path, END).is_err(),
                "what is there is not written over"
            );
        }
    }
}

#[test]
fn a_folder_goes_with_its_use_unless_it_gets_a_name() {
    let place = place("aside");
    let root = place.dir.join("copies");
    let first = Aside::new(&root).unwrap();
    let (gone, mode) = (
        first.path().to_path_buf(),
        std::fs::metadata(first.path())
            .unwrap()
            .permissions()
            .mode(),
    );
    assert_eq!(mode & 0o777, 0o700);
    drop(first);
    assert!(!gone.exists());
    // What a weapon that is gone left is deleted, and what another one works on is not, whatever its number is.
    let left = root.join(".take-0123456789abcdef");
    std::fs::create_dir(&left).unwrap();
    std::fs::write(left.join("content"), "a part").unwrap();
    std::fs::create_dir(root.join("kept")).unwrap();
    let used = Aside::new(&root).unwrap();
    let named = Aside::new(&root).unwrap().named("copy").unwrap();
    assert!(named.is_dir() && used.path().is_dir() && !left.exists());
    assert_eq!(names(&root).len(), 3);
    drop(used);
    assert_eq!(names(&root), ["copy", "kept"]);
    std::fs::write(named.join("f"), "x").unwrap();
    assert!(
        Aside::new(&root).unwrap().named("copy").is_err(),
        "a name that is taken"
    );
    assert!(Aside::new(&place.dir.join("no/such")).is_err());
}
