//! A medium that the operator named: whether it may be read, what it is and how large. It is opened for reading
//! alone. Whether anything else keeps it from being changed, only a person can tell.

use std::fs::{File, Metadata};
use std::io::{self, ErrorKind, Seek, SeekFrom};
use std::os::unix::fs::{FileExt, FileTypeExt};
use std::path::Path;

use rustix::fs::{Mode, OFlags};

/// How much is read at once. Every sector size in use divides it.
const BLOCK: u64 = 4096;
/// No single disk is larger than that, so what still answers there has no end.
const FAR: u64 = 1 << 46;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Medium {
    /// A disk, and not a file.
    pub device: bool,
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
    measured(File::from(opened)).map_err(failed)
}

fn measured(mut file: File) -> io::Result<Medium> {
    let is = file.metadata();
    let device = is.as_ref().is_ok_and(is_device);
    if !device && !is.is_ok_and(|is| is.is_file()) {
        return Err(io::Error::other("it is neither a disk nor a file"));
    }
    // macOS tells no length of a device, so its end is looked for.
    let bytes = match file.seek(SeekFrom::End(0)) {
        Ok(bytes) if bytes > 0 || !device => bytes,
        _ => end(|at| file.read_at(&mut [0; BLOCK as usize], at))?,
    };
    Ok(Medium { device, bytes })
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
        let medium = |device, bytes| Ok(Medium { device, bytes });
        assert_eq!(look(&file), medium(false, 1024));
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let why = |path: &Path| format!("{:?}", look(path).unwrap_err());
        assert!(why(&link).contains("through a link"));
        assert!(why(&dir).contains("neither a disk nor a file"));
        assert!(why(&dir.join("none")).contains("No such file"));
        // It answers everywhere, and the other nowhere.
        assert!(why(Path::new("/dev/zero")).contains("no end"));
        assert_eq!(look(Path::new("/dev/null")), medium(true, 0));
        let mut shut = std::fs::metadata(&file).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut shut, 0);
        std::fs::set_permissions(&file, shut).unwrap();
        // Root reads it all the same.
        let root = File::open(&file).is_ok();
        assert_eq!(look(&file) == Err(No::Right), !root);
        std::fs::remove_dir_all(dir).unwrap();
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
