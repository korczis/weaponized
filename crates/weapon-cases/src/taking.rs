//! Taking an image of a medium with a proven program: which part of it, what that needs, and what the program said
//! at the end. Nothing is started here.
//!
//! Its exit code and its `SUCCESS` are not enough. It tells the size of the whole medium also when it read a part
//! of it, and what it leaves behind when it is stopped is an image that nobody can tell from a whole one at a
//! glance. So the range comes from weapon, and how much the image holds from its verification.

use serde::{Deserialize, Serialize};

use crate::acquisition::Kind;
use crate::image::{bytes_in, hash, sectors, Judged, Sectors, Verdict, MOST_NAMED};
use crate::intake::MOST_TAKEN;
use crate::medium::Is;
use crate::outcome::Outcome;

/// An image holds whole sectors. The verification of one with a part of a sector fails.
pub const SECTOR: u64 = 512;

/// The part of a medium that is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Range {
    pub offset: u64,
    pub bytes: u64,
    /// The size of the medium.
    pub of: u64,
}

impl Range {
    /// From `offset`, or from the beginning, `bytes`, or all that follows.
    pub fn of(size: u64, offset: Option<u64>, bytes: Option<u64>) -> Result<Self, String> {
        let offset = offset.unwrap_or(0);
        let left = size.saturating_sub(offset);
        let bytes = bytes.unwrap_or(left);
        if bytes == 0 || bytes > left {
            return Err(format!(
                "the medium has {size} bytes, so nothing or not enough lies from byte {offset} on"
            ));
        }
        if !(offset | bytes).is_multiple_of(SECTOR) {
            return Err(format!(
                "an image holds whole sectors of {SECTOR} bytes, and this would be {bytes} bytes from byte {offset} on"
            ));
        }
        let range = Self {
            offset,
            bytes,
            of: size,
        };
        match range.image() > MOST_TAKEN {
            true => Err(format!(
                "a case takes over {MOST_TAKEN} bytes at most; name a smaller part with `offset` and `bytes`"
            )),
            false => Ok(range),
        }
    }

    /// What it is: an image of a medium only when all of a device is read. A file is the content that somebody
    /// put into it, a partition is what somebody made on a medium, and a range is what somebody chose.
    pub fn kind(&self, is: Is) -> Kind {
        match is {
            Is::Whole | Is::Device if self.bytes == self.of => Kind::PhysicalImage,
            _ => Kind::LogicalExport,
        }
    }

    /// The most bytes of the image: what does not compress, its checksums and its tables.
    fn image(&self) -> u64 {
        self.bytes.saturating_add(self.bytes / 64 + (1 << 20))
    }

    /// The room for the image and for the copy of it that the case keeps.
    pub fn needs(&self) -> u64 {
        self.image().saturating_mul(2)
    }

    /// Which sectors, and of what. Where nobody can tell whether a device is a whole medium, it says so.
    pub fn told(&self, medium: &str, is: Is) -> String {
        let (first, last) = (
            self.offset / SECTOR,
            (self.offset + self.bytes) / SECTOR - 1,
        );
        format!(
            "sectors {first} to {last} of {} `{medium}`, {} of its {} bytes",
            is.told(),
            self.bytes,
            self.of
        )
    }
}

/// What was seen in the answer. The judgement is modelled in `lean/Weapon/Taking.lean`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// It was stopped: it said so, or a signal ended it.
    pub stopped: bool,
    /// It said that it succeeded and ended with 0.
    pub success: bool,
    /// It told the SHA-256 of what it read.
    pub hash: bool,
    /// The medium was as large as when it was shown.
    pub size: bool,
    /// It told of parts that it could not read.
    pub errors: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    Whole,
    /// Read to its end, but for the parts that are named.
    ReadErrors,
    Cut,
    Failed,
}

pub fn judge(seen: Seen) -> End {
    match seen {
        Seen { stopped: true, .. } => End::Cut,
        Seen {
            success: true,
            hash: true,
            size: true,
            errors,
            ..
        } => [End::Whole, End::ReadErrors][usize::from(errors)],
        _ => End::Failed,
    }
}

/// Whether a case takes the image: it was read to its end, and its verification found that content in it.
pub fn taken(end: End, verified: bool) -> bool {
    matches!(end, End::Whole | End::ReadErrors) && verified
}

/// What the program said of an acquisition.
#[derive(Clone, Debug, PartialEq)]
pub struct Took {
    pub end: End,
    pub sha256: Option<String>,
    pub unread: Vec<Sectors>,
    /// How many unreadable places are not named.
    pub more: usize,
    /// The first words of an error.
    pub why: String,
}

/// Judge what `ewfacquire` answered, with its exit code, for a medium of `size` bytes.
pub fn took(said: &str, code: Option<i32>, size: u64) -> Took {
    let mut seen = Seen {
        stopped: code.is_none(),
        ..Seen::default()
    };
    let (mut sha256, mut unread) = (None, Vec::new());
    for line in said.lines().map(str::trim) {
        seen.stopped |= line == "ewfacquire: ABORTED";
        seen.success |= line == "ewfacquire: SUCCESS" && code == Some(0);
        seen.size |= line.starts_with("Media size:") && bytes_in(line) == Some(size);
        seen.errors |= line.starts_with("Errors reading device");
        if line.starts_with("SHA256 hash calculated over data:") {
            sha256 = line.split_whitespace().last().and_then(hash);
        }
        unread.extend(sectors(line));
    }
    seen.hash = sha256.is_some();
    seen.errors |= !unread.is_empty();
    let more = unread.len().saturating_sub(MOST_NAMED);
    unread.truncate(MOST_NAMED);
    // The first line says what it could not do, and the next one why.
    let all = said.lines().map(str::trim);
    let why = all.skip_while(|l| !l.starts_with("Unable to")).take(2);
    Took {
        end: judge(seen),
        sha256,
        unread,
        more,
        why: why.collect::<Vec<_>>().join(" "),
    }
}

impl Took {
    /// Whether the verification of the image found what was read: as many bytes as were asked for, with the
    /// hash that the acquisition told.
    pub fn is_in(&self, judged: &Judged, range: &Range) -> bool {
        judged.verdict == Verdict::Whole
            && judged.bytes == Some(range.bytes)
            && self.sha256.is_some()
            && judged.content.sha256 == self.sha256
    }

    /// The fact `read_errors`, from the program.
    pub fn errors(&self, program: &str) -> String {
        if self.end == End::Whole {
            return format!("none, as {program} told");
        }
        let all = self.unread.iter();
        let all: Vec<_> = all.map(|s| format!("{} to {}", s.first, s.last)).collect();
        let more = match self.more {
            0 => String::new(),
            more => format!(" and {more} more places"),
        };
        format!(
            "{program} could not read sectors {}{more}; what stands there in the image is not the content of the medium",
            all.join(", ")
        )
    }
}

impl End {
    pub fn outcome(self) -> Outcome {
        match self {
            Self::Whole => Outcome::Found,
            Self::ReadErrors => Outcome::Partial,
            Self::Cut => Outcome::Cancelled,
            Self::Failed => Outcome::Unreadable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::judged;

    const WHOLE: &str = include_str!("../tests/images/acquired.txt");
    const CUT: &str = include_str!("../tests/images/acquired-cut.txt");
    const KILLED: &str = include_str!("../tests/images/acquired-killed.txt");
    const FULL: &str = include_str!("../tests/images/acquired-full.txt");
    const DENIED: &str = include_str!("../tests/images/acquired-denied.txt");
    const VERIFIED: &str = include_str!("../tests/images/acquired-verified.txt");
    const SIZE: u64 = 4 << 20;

    #[test]
    fn a_range_lies_on_the_medium_and_holds_whole_sectors() {
        let all = Range::of(SIZE, None, None).unwrap();
        assert_eq!((all.offset, all.bytes, all.of), (0, SIZE, SIZE));
        assert_eq!(
            all.told("stick", Is::Whole),
            "sectors 0 to 8191 of the whole medium `stick`, 4194304 of its 4194304 bytes"
        );
        for (is, kind, word) in [
            (Is::File, Kind::LogicalExport, "the file that was named"),
            (Is::Whole, Kind::PhysicalImage, "the whole medium"),
            (
                Is::Partition,
                Kind::LogicalExport,
                "a partition of a medium",
            ),
            (Is::Device, Kind::PhysicalImage, "the device that was named"),
        ] {
            assert_eq!(all.kind(is), kind);
            assert!(all.told("m", is).contains(word));
        }
        assert!(all.needs() > 2 * SIZE);
        let rest = Range::of(SIZE, Some(1 << 20), None).unwrap();
        assert_eq!(rest.bytes, 3 << 20);
        let one = Range::of(SIZE, Some(1 << 20), Some(512)).unwrap();
        assert_eq!((one.bytes, one.kind(Is::Whole)), (512, Kind::LogicalExport));
        assert!(one
            .told("m", Is::Whole)
            .starts_with("sectors 2048 to 2048 of"));
        for (size, offset, bytes, why) in [
            (0, None, None, "has 0 bytes"),
            (SIZE, Some(SIZE), None, "nothing or not enough"),
            (SIZE, None, Some(0), "nothing or not enough"),
            (SIZE, Some(512), Some(SIZE), "nothing or not enough"),
            (SIZE, Some(u64::MAX), Some(1), "nothing or not enough"),
            (1000, None, None, "whole sectors"),
            (SIZE, Some(1), Some(512), "whole sectors"),
            (MOST_TAKEN, None, None, "a smaller part"),
        ] {
            let told = Range::of(size, offset, bytes).unwrap_err();
            assert!(told.contains(why), "{told}");
        }
    }

    #[test]
    fn what_the_program_printed_says_how_it_ended() {
        for (said, code, size, end) in [
            (WHOLE, Some(0), SIZE, End::Whole),
            (CUT, Some(1), 1_677_721_600, End::Cut),
            (KILLED, None, 1_677_721_600, End::Cut),
            (FULL, Some(1), SIZE, End::Failed),
            (DENIED, Some(1), SIZE, End::Failed),
            // Another medium than was shown, the words without the code, and no words at all.
            (WHOLE, Some(0), SIZE + 512, End::Failed),
            (WHOLE, Some(1), SIZE, End::Failed),
            ("", Some(0), SIZE, End::Failed),
            (&WHOLE.replace("SHA256", "SHA1"), Some(0), SIZE, End::Failed),
        ] {
            assert_eq!(took(said, code, size).end, end, "{said}");
        }
        assert_eq!(took(WHOLE, Some(0), SIZE).why, "");
        let denied = took(DENIED, Some(1), SIZE).why;
        assert!(denied.contains("access denied"), "{denied}");
        for (end, outcome) in [
            (End::Whole, Outcome::Found),
            (End::ReadErrors, Outcome::Partial),
            (End::Cut, Outcome::Cancelled),
            (End::Failed, Outcome::Unreadable),
        ] {
            assert_eq!(end.outcome(), outcome);
            assert_eq!(
                taken(end, true),
                outcome.is_whole() || end == End::ReadErrors
            );
            assert!(!taken(end, false));
        }
    }

    /// No medium here has an unreadable sector, so these lines follow the words that stand in the program and were
    /// not recorded.
    #[test]
    fn a_part_that_could_not_be_read_is_named() {
        let none = took(WHOLE, Some(0), SIZE);
        assert_eq!(none.errors("x 1"), "none, as x 1 told");
        let some = |n: u64| {
            let all: String = (0..n)
                .map(|n| {
                    format!(
                        "\tat sector(s): {n} - {n} number: 1 (offset: 0x00000000 of size: 512)\n"
                    )
                })
                .collect();
            let end = "ewfacquire: SUCCESS";
            let told = format!("Errors reading device:\n\ttotal number: {n}\n{all}");
            took(&WHOLE.replace(end, &(told + end)), Some(0), SIZE)
        };
        let two = some(2);
        assert_eq!((two.end, two.more), (End::ReadErrors, 0));
        let told = two.errors("x 1");
        let (places, _) = told.split_once("; ").unwrap();
        assert_eq!(places, "x 1 could not read sectors 0 to 0, 1 to 1");
        let many = some(1005);
        assert_eq!((many.unread.len(), many.more), (MOST_NAMED, 5));
        assert!(many.errors("x 1").contains("999 to 999 and 5 more places;"));
    }

    #[test]
    fn an_image_counts_when_its_verification_finds_what_was_read() {
        let (took, all) = (
            took(WHOLE, Some(0), SIZE),
            Range::of(SIZE, None, None).unwrap(),
        );
        let found = judged(VERIFIED, Some(0), None, None);
        assert!(took.is_in(&found, &all));
        let part = Range::of(SIZE, None, Some(512)).unwrap();
        assert!(!took.is_in(&found, &part));
        assert!(!took.is_in(&judged(VERIFIED, Some(1), None, None), &all));
        let other = Took {
            sha256: Some("0".repeat(64)),
            ..took.clone()
        };
        let none = Took {
            sha256: None,
            ..took
        };
        assert!(!other.is_in(&found, &all) && !none.is_in(&found, &all));
    }
}
