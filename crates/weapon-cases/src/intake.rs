//! Files that are too large to be held: an image or a recording is copied into a case, and out of it, piece by
//! piece while it is hashed. Under its name stands only what was written whole.

use std::collections::hash_map::RandomState;
use std::fs::{DirBuilder, File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{flock, FlockOperation, Mode, OFlags};
use sha2::{Digest, Sha256};

use crate::acquisition::{Acquisition, Segment, MEDIA};
use crate::case::{Artifact, Case, Entry, Run};
use crate::store::{now, put, Cases};
use crate::who::By;

/// The most bytes of one image or recording with all its segments.
pub const MOST_TAKEN: u64 = 1 << 40;
/// What stays free on the disk. Without room weapon could not write its log any more.
pub const SPARE: u64 = 1 << 30;
/// How much is read at once, and after how much the free space is looked at again.
const PIECE: usize = 1 << 20;
const LOOK: u64 = 64 << 20;

/// Whether nobody waits any more.
pub type Stop<'a> = &'a dyn Fn() -> bool;

/// What went wrong, with what it was about.
pub fn because<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> String + '_ {
    move |e| format!("{what}: {e}")
}

/// Whether a name is that of a file in a folder, and leads nowhere else.
pub fn plain(name: &str) -> bool {
    let odd = |c: char| c == '/' || c.is_control();
    !name.is_empty() && !name.starts_with('.') && !name.contains(odd)
}

/// Whether `needs` more bytes fit and leave something free.
fn room(needs: u64, free: u64) -> Result<(), String> {
    match free.saturating_sub(SPARE) >= needs {
        true => Ok(()),
        false => Err(format!(
            "it needs {needs} bytes, {free} are free and {SPARE} of them stay free"
        )),
    }
}

/// What a user may still write there.
pub fn free(folder: &Path) -> io::Result<u64> {
    let told = rustix::fs::statvfs(folder)?;
    Ok(told.f_bavail.saturating_mul(told.f_frsize))
}

/// The free room where this folder lies, or will lie once it is made. It may be a link to another disk.
pub fn free_at(root: &Path) -> io::Result<u64> {
    free(root).or_else(|_| free(root.parent().unwrap_or(root)))
}

/// The folder whose files may be taken over.
pub struct Folder {
    dir: OwnedFd,
    path: PathBuf,
}

/// A file of it that is open, as it was when it was opened.
pub struct Found {
    pub name: String,
    pub bytes: u64,
    file: File,
    changed: (i64, i64),
}

impl Folder {
    pub fn open(path: &Path) -> Result<Self, String> {
        let how = OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::RDONLY;
        let dir =
            rustix::fs::open(path, how, Mode::empty()).map_err(because("the intake folder"))?;
        let path = path.into();
        Ok(Self { dir, path })
    }

    pub fn names(&self) -> Result<Vec<String>, String> {
        let all = std::fs::read_dir(&self.path).map_err(because("the intake folder"))?;
        let names = all
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok());
        Ok(names.filter(|n| plain(n)).collect())
    }

    /// Open a file by its plain name. A link is not followed, and a pipe or a device is no file.
    pub fn file(&self, name: &str) -> Result<Found, String> {
        if !plain(name) {
            return Err(
                "`name` is the plain name of a file in the intake folder, without a path".into(),
            );
        }
        let how = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::RDONLY;
        let what = format!("`{name}` in the intake folder");
        let file = rustix::fs::openat(&self.dir, name, how, Mode::empty());
        let file = File::from(file.map_err(because(&what))?);
        let is = file.metadata().map_err(because(&what))?;
        if !is.is_file() || is.len() == 0 {
            return Err(format!("{what}: it is no file, or an empty one"));
        }
        Ok(Found {
            name: name.into(),
            bytes: is.len(),
            changed: (is.mtime(), is.mtime_nsec()),
            file,
        })
    }
}

impl Found {
    /// The first bytes, and the last `most`.
    pub fn edges(&self, first: usize, most: u64) -> io::Result<(Vec<u8>, Vec<u8>)> {
        edges(&self.file, self.bytes, first, most)
    }

    /// Whether it is still as long and as old as when it was opened.
    fn same(&self) -> io::Result<()> {
        let is = self.file.metadata()?;
        let same = is.len() == self.bytes && (is.mtime(), is.mtime_nsec()) == self.changed;
        same.then_some(())
            .ok_or_else(|| io::Error::other("it was changed while it was copied"))
    }
}

fn edges(file: &File, bytes: u64, first: usize, most: u64) -> io::Result<(Vec<u8>, Vec<u8>)> {
    use std::os::unix::fs::FileExt;
    let mut head = vec![0; first.min(bytes as usize)];
    file.read_exact_at(&mut head, 0)?;
    let mut tail = vec![0; most.min(bytes) as usize];
    let at = bytes - tail.len() as u64;
    file.read_exact_at(&mut tail, at)?;
    Ok((head, tail))
}

/// What was written while it was hashed.
pub struct Poured {
    to: File,
    sha: Sha256,
    bytes: u64,
    /// The most bytes that are kept.
    most: u64,
    looked: u64,
    folder: PathBuf,
}

impl Poured {
    /// A new file for this user alone.
    fn new(path: &Path) -> io::Result<Self> {
        let to = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        Ok(Self {
            to,
            sha: Sha256::new(),
            bytes: 0,
            most: u64::MAX,
            looked: 0,
            folder: path.parent().unwrap_or(path).into(),
        })
    }

    fn piece(&mut self, piece: &[u8]) -> io::Result<()> {
        if self.bytes >= self.looked {
            self.looked += LOOK;
            room(LOOK, free(&self.folder)?).map_err(io::Error::other)?;
        }
        self.bytes += piece.len() as u64;
        if self.bytes > self.most {
            let why = format!("it is larger than the {} bytes that may be kept", self.most);
            return Err(io::Error::other(why));
        }
        self.sha.update(piece);
        self.to.write_all(piece)
    }

    fn all(&mut self, mut from: impl Read, stop: Stop) -> io::Result<()> {
        let mut piece = vec![0; PIECE];
        loop {
            if stop() {
                return Err(io::Error::other(
                    "stopped, because nobody waited for it any more",
                ));
            }
            match from.read(&mut piece)? {
                0 => return Ok(()),
                n => self.piece(&piece[..n])?,
            }
        }
    }

    /// The hash, once it is on the disk.
    fn end(self) -> io::Result<(String, u64)> {
        self.to.sync_all()?;
        Ok((hex(self.sha), self.bytes))
    }
}

fn hex(sha: Sha256) -> String {
    sha.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The content of an image as a program writes it, which ends with words of that program. They are held back.
pub struct Raw {
    to: Poured,
    last: Vec<u8>,
    words: &'static str,
}

impl Raw {
    pub fn new(path: &Path, words: &'static str) -> io::Result<Self> {
        let (to, last) = (Poured::new(path)?, Vec::new());
        Ok(Self { to, last, words })
    }

    /// Keep no more than that. A small file can hold a content that fills any disk.
    pub fn at_most(mut self, most: u64) -> Self {
        self.to.most = most;
        self
    }

    /// The hash and the length of the content. Whether that is all of it, only the hash can tell.
    pub fn end(mut self) -> io::Result<(String, u64)> {
        if self.last != self.words.as_bytes() {
            self.to.piece(&self.last)?;
        }
        self.to.end()
    }
}

impl Write for Raw {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        self.last.extend(piece);
        let content = self.last.len().saturating_sub(self.words.len());
        self.to.piece(&self.last[..content])?;
        self.last.drain(..content);
        Ok(piece.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.to.to.flush()
    }
}

/// What a hidden folder is called until it gets a name. Two weapons that share a folder can have the same number of
/// a process, so the name is random.
const HIDDEN: &str = ".take-";

fn unnamed() -> String {
    format!("{HIDDEN}{:016x}", RandomState::new().hash_one(0))
}

/// Hold a folder until it is closed, or until this process ends, however it ends. None when somebody else holds it,
/// and where the file system knows no such lock.
fn held(folder: &Path, how: FlockOperation) -> Option<OwnedFd> {
    let open = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
    let folder = rustix::fs::open(folder, open, Mode::empty()).ok()?;
    flock(&folder, how).ok().map(|()| folder)
}

/// Delete what a weapon that is gone left without a name. What somebody still holds stays, and so does everything
/// where nothing can be held.
pub fn sweep(root: &Path) {
    // The operator may have put it on another disk by a link.
    let real = root.canonicalize().ok();
    // Whoever makes a folder holds the root until it holds the folder.
    let hold = |root: PathBuf| held(&root, FlockOperation::LockExclusive).map(|lock| (lock, root));
    let locked = real.and_then(hold);
    let Some((_root, root)) = locked else {
        return;
    };
    let all = std::fs::read_dir(root).into_iter().flatten().flatten();
    for left in all.filter(|e| e.file_name().to_string_lossy().starts_with(HIDDEN)) {
        if held(&left.path(), FlockOperation::NonBlockingLockExclusive).is_some() {
            let _ = std::fs::remove_dir_all(left.path());
        }
    }
}

/// Where the root can be held, the folder in it has to be held too, or another weapon deletes it while it is used.
fn both(root: Option<&OwnedFd>, own: Option<OwnedFd>) -> Result<Option<OwnedFd>, String> {
    match (root, own) {
        (Some(_), None) => Err("a folder for the copy: it cannot be locked".into()),
        (_, own) => Ok(own),
    }
}

/// A folder of this user alone. It goes with its use, unless it gets a name. When weapon is killed, the next
/// [`sweep`] deletes it.
pub struct Aside {
    path: PathBuf,
    _held: Option<OwnedFd>,
}

impl Aside {
    pub fn new(root: &Path) -> Result<Self, String> {
        let what = "a folder for the copy";
        let folder = |path: &Path| DirBuilder::new().mode(0o700).create(path);
        match folder(root) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(because(what)(e)),
            _ => {}
        }
        // A program tells where a file lies without links, and a lock lies on the folder and not on a link to it.
        let root = root.canonicalize().map_err(because(what))?;
        sweep(&root);
        let path = root.join(unnamed());
        let of_root = held(&root, FlockOperation::LockExclusive);
        let own = folder(&path).map_err(because(what)).and_then(|()| {
            let own = held(&path, FlockOperation::NonBlockingLockExclusive);
            both(of_root.as_ref(), own)
        });
        let _held = own.inspect_err(|_| drop(std::fs::remove_dir(&path)))?;
        Ok(Self { path, _held })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where it will lie under this name.
    pub fn place(&self, name: &str) -> PathBuf {
        self.path.with_file_name(name)
    }

    pub fn named(mut self, name: &str) -> Result<PathBuf, String> {
        let to = self.place(name);
        std::fs::rename(&self.path, &to).map_err(because("the copy got no name"))?;
        // Nothing lies at the old place, so nothing is deleted.
        self.path = PathBuf::new();
        Ok(to)
    }
}

impl Drop for Aside {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// What one take brings into a case. The bytes get their place first, and then all lines are written at once.
struct Entering<'a> {
    objects: &'a Path,
    case: Case,
    lines: Vec<Entry>,
    /// What no line names yet. When the lines are not written, it goes.
    placed: Vec<PathBuf>,
}

impl Entering<'_> {
    fn artifact(
        &mut self,
        new: Artifact,
        place: impl FnOnce(&Path) -> io::Result<()>,
        what: &str,
    ) -> Result<String, String> {
        match self.case.artifact_to_add(new)? {
            Err(id) => Ok(id),
            Ok(new) => {
                let to = self.objects.join(&new.sha256);
                place(&to).map_err(because(what))?;
                let known = self.case.artifacts.iter().any(|a| a.sha256 == new.sha256);
                self.placed.extend((!known).then_some(to));
                let id = new.id.clone();
                self.case.artifacts.push(new.clone());
                self.lines.push(Entry::Artifact(new));
                Ok(id)
            }
        }
    }
}

impl Drop for Entering<'_> {
    fn drop(&mut self) {
        self.placed.iter().for_each(|path| {
            let _ = std::fs::remove_file(path);
        });
    }
}

/// An acquisition in a case.
pub struct Taken {
    pub id: String,
    pub sha256: String,
    pub record: Acquisition,
}

impl Cases {
    /// Copy files into a case, with the record that makes one acquisition of them and the run that made them. All that
    /// needs room is on the disk before the first line, and the lines are one write: the files, the run, the record.
    /// So the case holds all of it or nothing.
    pub fn take<'a>(
        &self,
        id: &str,
        files: &[Found],
        from: (&str, Option<String>),
        record: impl FnOnce(Vec<Segment>) -> (Acquisition, Option<Run>),
        caller: impl Into<By<'a>>,
        stop: Stop,
    ) -> Result<Taken, String> {
        let (source, acquired) = from;
        let caller = caller.into();
        let objects = self.folder(id)?.join("objects");
        let needs: u64 = files.iter().map(|f| f.bytes).sum();
        if needs > MOST_TAKEN {
            return Err(format!(
                "it has {needs} bytes, and weapon takes over {MOST_TAKEN} at most"
            ));
        }
        room(needs, free(&objects).map_err(because("the free space"))?)?;
        let hidden = Aside::new(self.root())?;
        let mut copied = Vec::new();
        for (n, found) in files.iter().enumerate() {
            let path = hidden.path().join(n.to_string());
            let copy = || -> io::Result<String> {
                let mut to = Poured::new(&path)?;
                to.all(&found.file, stop)?;
                found.same()?;
                Ok(to.end()?.0)
            };
            let what = format!("`{}` was not taken over", found.name);
            let sha256 = copy().map_err(because(&what))?;
            copied.push((path, sha256));
        }
        let mut journal = self.journal(id)?;
        let mut entering = Entering {
            objects: &objects,
            case: Case::of(id, &journal.lines, &journal.head),
            lines: Vec::new(),
            placed: Vec::new(),
        };
        let new = |name: &str, media: &str| Artifact {
            id: String::new(),
            sha256: String::new(),
            bytes: 0,
            name: name.into(),
            media: media.into(),
            source: source.into(),
            acquired: acquired.clone(),
            made: None,
        };
        let mut segments = Vec::new();
        for (found, (path, sha256)) in files.iter().zip(copied) {
            let mut new = new(&found.name, "application/octet-stream");
            (new.sha256, new.bytes) = (sha256.clone(), found.bytes);
            let place = |to: &Path| std::fs::rename(&path, to);
            let id = entering.artifact(new, place, "the artifact was not written")?;
            segments.push(Segment {
                artifact: id,
                name: found.name.clone(),
                sha256,
                bytes: found.bytes,
            });
        }
        let (mut record, run) = record(segments);
        let run = run.map(|run| entering.case.run_to_add(run)).transpose()?;
        record.run = run.as_ref().map(|run| run.id.clone());
        let text = serde_json::to_string_pretty(&record).expect("a record holds only texts") + "\n";
        let mut new = new(&format!("{}.acquisition.json", files[0].name), MEDIA);
        (new.sha256, new.bytes) = (crate::journal::hash(text.as_bytes()), text.len() as u64);
        let sha256 = new.sha256.clone();
        entering.lines.extend(run.map(Entry::Run));
        let place = |_: &Path| put(&objects, &sha256, text.as_bytes());
        let id = entering.artifact(new, place, "the record was not written")?;
        let lines = std::mem::take(&mut entering.lines);
        let written = journal.append_all(now(), caller, lines);
        // A line that may stand there has to find its bytes.
        entering
            .placed
            .retain(|_| written.is_err() && !journal.torn);
        written?;
        Ok(Taken { id, sha256, record })
    }

    fn object(&self, case: &Case, artifact: &str) -> Result<(File, Artifact), String> {
        let known = case.artifact(artifact)?;
        let path = self.folder(&case.id)?.join("objects").join(&known.sha256);
        let open = || -> io::Result<File> {
            if !std::fs::symlink_metadata(&path)?.is_file() {
                return Err(io::Error::other("it is not a file"));
            }
            File::open(&path)
        };
        let file = open().map_err(because(&format!("the artifact `{artifact}`")))?;
        Ok((file, known.clone()))
    }

    /// Read an artifact of any size once more, and compare its hash.
    pub fn intact(&self, case: &Case, artifact: &str) -> Result<(), String> {
        let (file, known) = self.object(case, artifact)?;
        let (mut file, mut sha) = (file, Sha256::new());
        io::copy(&mut file, &mut sha).map_err(because(&format!("the artifact `{artifact}`")))?;
        is(&known, &hex(sha))
    }

    /// Copy an artifact of any size into a new file. Nothing stays there when its hash differs.
    pub fn copy(&self, case: &Case, artifact: &str, to: &Path, stop: Stop) -> Result<(), String> {
        let (file, known) = self.object(case, artifact)?;
        let copy = || -> io::Result<String> {
            let mut to = Poured::new(to)?;
            to.all(file, stop)?;
            Ok(to.end()?.0)
        };
        let copied = copy().map_err(because(&format!(
            "the artifact `{artifact}` was not copied"
        )));
        copied
            .and_then(|sha256| is(&known, &sha256))
            .inspect_err(|_| drop(std::fs::remove_file(to)))
    }

    /// The first bytes of an artifact, and the last `most`.
    pub fn edges(
        &self,
        case: &Case,
        artifact: &str,
        first: usize,
        most: u64,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let (file, known) = self.object(case, artifact)?;
        edges(&file, known.bytes, first, most)
            .map_err(because(&format!("the artifact `{artifact}`")))
    }
}

fn is(known: &Artifact, sha256: &str) -> Result<(), String> {
    match sha256 == known.sha256 {
        true => Ok(()),
        false => Err(format!(
            "the artifact `{}` is not what was put in: its hash differs",
            known.id
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Another weapon sweeps what it can lock.
    #[test]
    fn a_folder_that_cannot_be_held_is_not_used_where_the_others_can() {
        let lock = || held(&std::env::temp_dir(), FlockOperation::NonBlockingLockShared);
        let (root, own) = (lock(), lock());
        assert!(both(root.as_ref(), None).is_err());
        assert!(both(root.as_ref(), own).unwrap().is_some());
        assert!(both(None, None).unwrap().is_none());
    }
}
