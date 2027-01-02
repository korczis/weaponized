//! A medium that the operator named: whether it may be read, what it is and how large. It is opened for reading
//! alone. Whether anything else keeps it from being changed, only a person can tell.

use std::fs::{File, Metadata};
use std::io::{self, ErrorKind, Seek, SeekFrom};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::path::Path;

use rustix::fs::{major, minor, Mode, OFlags};
use serde::Serialize;

/// How much is read at once. Every sector size in use divides it.
const BLOCK: u64 = 4096;
/// No single disk is larger than that, so what still answers there has no end.
const FAR: u64 = 1 << 46;

/// What lies at the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Is {
    File,
    /// A disk as the system sees it, with all its partitions.
    Whole,
    Partition,
    /// A device, and the system does not tell whether it is a whole medium.
    Device,
}

impl Is {
    /// What is read, for the plan and for the record.
    pub fn told(self) -> &'static str {
        match self {
            Self::File => "the file that was named as",
            Self::Whole => "the whole medium",
            Self::Partition => "a partition of a medium, and not of all of it, named as",
            Self::Device => {
                "the device that was named (weapon cannot tell whether that is a whole medium) as"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Medium {
    pub is: Is,
    pub bytes: u64,
}

/// Why it is not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum No {
    /// This user has no right to it. weapon does not take a higher one.
    Right,
    Other(String),
}

/// What lies at this path. A link on the way is refused: it could lead elsewhere the next time.
pub fn look(path: &Path) -> Result<Medium, No> {
    let failed = |e: io::Error| match e.kind() {
        ErrorKind::PermissionDenied => No::Right,
        _ => No::Other(e.to_string()),
    };
    let real = path.canonicalize().map_err(failed)?;
    if real != path {
        let why = "its path goes through a link; name the place itself";
        return Err(No::Other(why.into()));
    }
    // A terminal or a pipe would be waited for.
    let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let opened = rustix::fs::open(path, how | OFlags::CLOEXEC, Mode::empty());
    let opened = opened.map_err(|e| failed(e.into()))?;
    measured(File::from(opened), path).map_err(failed)
}

fn measured(mut file: File, path: &Path) -> io::Result<Medium> {
    let is = file.metadata();
    let device = is.as_ref().is_ok_and(is_device);
    if !device && !is.as_ref().is_ok_and(Metadata::is_file) {
        return Err(io::Error::other("it is neither a disk nor a file"));
    }
    // macOS tells no length of a device, so its end is looked for.
    let bytes = match file.seek(SeekFrom::End(0)) {
        Ok(bytes) if bytes > 0 || !device => bytes,
        _ => end(|at| file.read_at(&mut [0; BLOCK as usize], at))?,
    };
    let is = match device {
        false => Is::File,
        true => named(path)
            .unwrap_or_else(|| is.map_or(Is::Device, |is| numbered(Path::new("/sys/dev"), &is))),
    };
    Ok(Medium { is, bytes })
}

/// macOS tells a partition by its name alone: `disk4s2`, or `rdisk4s2`. A name without that is still no proof of a
/// whole medium: it may be a container of volumes that lies in a partition.
fn named(path: &Path) -> Option<Is> {
    let name = path.file_name()?.to_str()?;
    let name = name.strip_prefix('r').unwrap_or(name);
    let rest = name.strip_prefix("disk")?;
    let parts: Vec<_> = rest.split('s').collect();
    let number = |part: &&str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    (parts.len() > 1 && parts.iter().all(number)).then_some(Is::Partition)
}

/// Linux tells it under the number of the device, whatever its name is. Only a disk has a place where it is plugged
/// in; an encrypted or a joined volume has none.
fn numbered(sys: &Path, is: &Metadata) -> Is {
    let kind = ["char", "block"][usize::from(is.file_type().is_block_device())];
    let number = format!("{}:{}", major(is.rdev() as _), minor(is.rdev() as _));
    let of = sys.join(kind).join(number);
    match (of.join("partition").exists(), of.join("device").exists()) {
        (true, _) => Is::Partition,
        (_, true) => Is::Whole,
        _ => Is::Device,
    }
}

fn is_device(is: &Metadata) -> bool {
    is.file_type().is_block_device() || is.file_type().is_char_device()
}

/// Where the reading ends. A place that cannot be read is not the end: it may be a bad sector.
fn end(read: impl Fn(u64) -> io::Result<usize>) -> io::Result<u64> {
    let there = |block: u64| !matches!(read(block * BLOCK), Ok(0));
    // Something is at `low`, and nothing at `high`.
    let (mut low, mut high) = (0, 1);
    if !there(0) {
        return Ok(0);
    }
    while there(high) {
        (low, high) = (high, high * 2);
        if high > FAR / BLOCK {
            return Err(io::Error::other("it has no end that can be found"));
        }
    }
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        match there(middle) {
            true => low = middle,
            false => high = middle,
        }
    }
    read(low * BLOCK).map(|n| low * BLOCK + n as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_a_device_and_a_link_are_told_apart() {
        let dir = std::env::temp_dir().join(format!("weapon-medium-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let file = dir.join("disk.raw");
        std::fs::write(&file, [7; 1024]).unwrap();
        let medium = |is, bytes| Ok(Medium { is, bytes });
        assert_eq!(look(&file), medium(Is::File, 1024));
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let why = |path: &Path| format!("{:?}", look(path).unwrap_err());
        assert!(why(&link).contains("through a link"));
        assert!(why(&dir).contains("neither a disk nor a file"));
        assert!(why(&dir.join("none")).contains("No such file"));
        // It answers everywhere, and the other nowhere.
        assert!(why(Path::new("/dev/zero")).contains("no end"));
        assert_eq!(look(Path::new("/dev/null")), medium(Is::Device, 0));
        let mut shut = std::fs::metadata(&file).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut shut, 0);
        std::fs::set_permissions(&file, shut).unwrap();
        // Root reads it all the same.
        let root = File::open(&file).is_ok();
        assert_eq!(look(&file) == Err(No::Right), !root);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_partition_is_no_whole_medium() {
        for (name, is) in [
            ("disk4s1", true),
            ("rdisk4s1", true),
            ("disk3s1s1", true),
            ("disk4", false),
            ("rdisk4", false),
            ("disks", false),
            ("disk4s", false),
            ("sdb1", false),
            ("random", false),
        ] {
            let path = Path::new("/dev").join(name);
            assert_eq!(named(&path), is.then_some(Is::Partition), "{name}");
        }
        assert_eq!(named(Path::new("/")), None);
        // The folder that Linux keeps of its devices, made here for the one that is everywhere.
        let sys = std::env::temp_dir().join(format!("weapon-sys-{}", std::process::id()));
        let null = std::fs::metadata("/dev/null").unwrap();
        let number = format!("{}:{}", major(null.rdev() as _), minor(null.rdev() as _));
        let of = sys.join("char").join(number);
        std::fs::create_dir_all(&of).unwrap();
        assert_eq!(numbered(&sys, &null), Is::Device);
        std::fs::create_dir(of.join("device")).unwrap();
        assert_eq!(numbered(&sys, &null), Is::Whole);
        std::fs::write(of.join("partition"), "1").unwrap();
        assert_eq!(numbered(&sys, &null), Is::Partition);
        let of_a_file = std::fs::metadata(of.join("partition")).unwrap();
        assert_eq!(numbered(&sys, &of_a_file), Is::Device);
        std::fs::remove_dir_all(sys).unwrap();
    }

    #[test]
    fn the_end_is_found_also_behind_a_bad_sector() {
        for size in [1, 512, 4096, 4608, 1 << 20, (1 << 40) + 512] {
            let read = |at: u64| Ok(size_at(size, at));
            assert_eq!(end(read).unwrap(), size);
        }
        let bad = |at: u64| match at {
            4096..8192 => Err(io::Error::other("bad")),
            _ => Ok(size_at(1 << 20, at)),
        };
        assert_eq!(end(bad).unwrap(), 1 << 20);
        // When the last block is the bad one, nobody can tell how much of it there is.
        let last = |at: u64| match at {
            4096..8192 => Err(io::Error::other("bad")),
            _ => Ok(size_at(8192, at)),
        };
        assert!(end(last).is_err());
    }

    fn size_at(size: u64, at: u64) -> usize {
        size.saturating_sub(at).min(BLOCK) as usize
    }
}
