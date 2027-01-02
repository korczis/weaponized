//! A few echo requests to one address, as ping sends them, and what came back (ADR 0034).
//!
//! An engagement grants ICMP by a field of its own. How many requests are sent, how far apart and how large they
//! are is bounded here, since the ping of macOS sends a user's requests 2 ms apart. An address that can
//! stand for many machines is refused: one request to it has many answers.

use std::net::Ipv4Addr;

use chrono::{DateTime, Utc};
use weapon_core::engagement::{Action, Engagement, Permit, Planned};
use weapon_core::Ipv4Range;

use crate::parse::{Finding, Reader};
use crate::target::Target;

/// The most requests of one run.
pub const MOST: u64 = 10;
/// The most seconds between two of them.
pub const SLOWEST: u64 = 60;
/// The most bytes in one, besides the headers. More would be sent in pieces on some ways.
pub const LARGEST: u64 = 1024;
/// How many seconds an answer may take.
const WAIT: u64 = 2;
/// The seconds that ping has besides, to start and to tell its summary.
const SPARE: u64 = 3;
/// The longest text that is told of an error.
const LONGEST: usize = 200;
/// The language of its output. The ping of Linux translates it, and the reader knows one.
pub const ENVIRONMENT: (&str, &str) = ("LC_ALL", "C");

/// What is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Echo {
    pub count: u64,
    /// Seconds between two requests.
    pub interval: u64,
    /// Bytes in each.
    pub size: u64,
    /// Addresses to leave out, besides those the engagement leaves out.
    pub exclude: Vec<String>,
}

impl Default for Echo {
    fn default() -> Self {
        Self {
            count: 3,
            interval: 1,
            size: 56,
            exclude: vec![],
        }
    }
}

impl Echo {
    /// Each bound, and why the value is outside it.
    fn bounded(&self) -> Result<(), String> {
        for (name, value, least, most) in [
            ("count", self.count, 1, MOST),
            // At least a second, so that this is never a flood.
            ("interval", self.interval, 1, SLOWEST),
            ("size", self.size, 0, LARGEST),
        ] {
            if !(least..=most).contains(&value) {
                return Err(format!("`ping` takes {least} to {most} as `{name}`"));
            }
        }
        Ok(())
    }

    /// How long it takes when nobody answers.
    fn seconds(&self) -> u64 {
        (self.count - 1) * self.interval + WAIT + SPARE
    }
}

/// Some requests that were permitted. Only [`allow`] makes them.
#[derive(Debug)]
pub struct Allowed {
    pub permit: Permit,
    echo: Echo,
    to: Ipv4Addr,
}

/// Judge some requests to one address.
pub fn allow(
    engagement: &Engagement,
    target: &str,
    echo: Echo,
    now: DateTime<Utc>,
) -> Result<Allowed, String> {
    echo.bounded()?;
    let to = target.trim_matches(' ').parse::<Ipv4Addr>();
    let to = to.map_err(|_| "`ping` takes one IPv4 address, no name and no network")?;
    let action = Action {
        targets: vec![to.to_string()],
        exclude: echo.exclude.clone(),
        ports: String::new(),
        // One a second at most, so this is the least rate there is.
        rate: 1,
        seconds: echo.seconds(),
        offline: false,
    };
    let permit = engagement.permit_echo(action, now)?;
    if let Some(why) = many(to, &engagement.targets) {
        return Err(format!("{to} is {why}, and `ping` asks one machine"));
    }
    permit.covers(&Planned {
        ranges: vec![to.to_string()],
        ports: String::new(),
        rate: 1.0,
        transmits: true,
        fingerprint: String::new(),
        steps: vec![],
    })?;
    Ok(Allowed { permit, echo, to })
}

/// Why an address can stand for more than one machine, or for none. The mask of a network far away is not
/// known here, so the usual last octets are refused, and the ends of each network as the engagement writes it.
fn many(to: Ipv4Addr, networks: &[String]) -> Option<&'static str> {
    let first = to.octets()[0];
    let ends = |text: &String| {
        let range = Ipv4Range::parse(text).ok().filter(|_| text.contains('/'));
        // A network of two addresses has no broadcast address (RFC 3021).
        let range = range.filter(|range| range.end - range.start > 1);
        range.is_some_and(|range| [range.start, range.end].contains(&to.into()))
    };
    if first == 0 || first >= 240 {
        return Some("no address of a machine");
    }
    if to.is_multicast() {
        return Some("a multicast address");
    }
    let usual = [0, 255].contains(&to.octets()[3]);
    (usual || networks.iter().any(ends)).then_some("the address of a network or its broadcast")
}

impl Allowed {
    /// The words of ping. `-n` keeps it from asking a name server who answered.
    pub fn argv(&self) -> Vec<String> {
        // Milliseconds on macOS, seconds on Linux.
        let wait = WAIT * if cfg!(target_os = "macos") { 1000 } else { 1 };
        let Echo {
            count,
            interval,
            size,
            ..
        } = self.echo;
        let numbers = [("-c", count), ("-i", interval), ("-s", size), ("-W", wait)];
        let numbers = numbers
            .iter()
            .flat_map(|(flag, n)| [flag.to_string(), n.to_string()]);
        let words = std::iter::once("-n".to_string()).chain(numbers);
        words.chain([self.to.to_string()]).collect()
    }
}

/// Reads the output of both pings. Each request and answer is a line; what counts is the summary.
#[derive(Debug)]
pub struct Answers {
    of: Target,
    summed: bool,
}

impl Answers {
    pub fn new(of: Target) -> Self {
        Self { of, summed: false }
    }

    fn says(&self, kind: &'static str, title: &str) -> Vec<Finding> {
        vec![Finding {
            kind,
            target: self.of.clone(),
            title: title.chars().take(LONGEST).collect(),
        }]
    }
}

/// `3 packets transmitted, 2 packets received, 33.3% packet loss` of macOS, and of Linux
/// `3 packets transmitted, 2 received, +1 errors, 33.3333% packet loss, time 2003ms`.
fn summary(line: &str) -> Option<(u64, u64)> {
    let (sent, rest) = line.split_once(" packets transmitted, ")?;
    let (received, _) = rest
        .split_once(" received")
        .filter(|_| line.contains("% packet loss"))?;
    let received = received.trim_end_matches(" packets");
    sent.parse().ok().zip(received.parse().ok())
}

/// Who sent a line, and what it says: `64 bytes from A: text` and `From A icmp_seq=1 text`.
fn sent_by(line: &str) -> Option<(&str, &str)> {
    if let Some(rest) = line.strip_prefix("From ") {
        let (from, rest) = rest.split_once(' ')?;
        let (_, text) = rest.split_once(' ')?;
        return Some((from.trim_end_matches(':'), text));
    }
    let (size, rest) = line.split_once(" bytes from ")?;
    size.parse::<u32>().ok()?;
    rest.split_once(": ")
}

/// The shortest, the usual and the longest way, of `… min/avg/max/… = 1/2/3/4 ms`.
fn times(line: &str) -> Option<&str> {
    let (what, rest) = line.split_once(" = ")?;
    let known = ["round-trip min/avg/max/stddev", "rtt min/avg/max/mdev"].contains(&what);
    let (times, _) = rest.rsplit_once('/').filter(|_| known)?;
    let number = |text: &str| text.parse::<f64>().is_ok();
    (times.split('/').count() == 3 && times.split('/').all(number)).then_some(times)
}

impl Reader for Answers {
    fn push(&mut self, line: &str) -> Vec<Finding> {
        let line = line.trim_end();
        if let Some((sent, received)) = summary(line) {
            self.summed = true;
            return self.says("echo-replies", &format!("{received} of {sent}"));
        }
        if let Some(times) = times(line) {
            return self.says("round-trip", &format!("{times} ms"));
        }
        let Some((from, text)) = sent_by(line) else {
            return vec![];
        };
        // Nobody knows who wrote this, so it has to be an address before it is told.
        let Ok(from) = from.parse::<Ipv4Addr>() else {
            return vec![];
        };
        if !text.starts_with("icmp_seq=") {
            let clean: String = text.chars().filter(|c| !c.is_control()).collect();
            return self.says("icmp-error", &format!("{from}: {}", clean.trim()));
        }
        match from.to_string() == self.of.to_string() {
            true => vec![],
            // So the address stood for more than one machine, or somebody answers in its place.
            false => self.says("other-answer", &from.to_string()),
        }
    }

    fn missing(&self) -> Option<&'static str> {
        (!self.summed).then_some("ping gave no summary, so nobody knows how many answers came")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2030-01-01T00:00:00Z";

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().unwrap()
    }

    fn engagement(icmp: bool) -> Engagement {
        serde_json::from_value(serde_json::json!({
            "reference": "letter 7",
            "targets": ["192.0.2.0/26", "192.0.2.64-192.0.2.99", "198.51.100.8/31", "0.0.0.0-0.0.0.9",
                "224.0.0.0-255.255.255.255", "203.0.113.255"],
            "exclude": ["192.0.2.1"], "ports": "80", "icmp": icmp, "rate": 1, "seconds": 60,
            "expires": "2030-01-02T00:00:00Z"
        }))
        .unwrap()
    }

    fn judged(target: &str, change: impl Fn(&mut Echo)) -> Result<Allowed, String> {
        let mut echo = Echo::default();
        change(&mut echo);
        allow(&engagement(true), target, echo, at(NOW))
    }

    #[test]
    fn icmp_needs_a_grant_of_its_own() {
        let echo = Echo::default;
        let said = allow(&engagement(false), "192.0.2.7", echo(), at(NOW)).unwrap_err();
        assert!(said.contains("`icmp = true`"), "{said}");
        let allowed = allow(&engagement(true), " 192.0.2.7 ", echo(), at(NOW)).unwrap();
        assert_eq!(allowed.permit.action().targets, ["192.0.2.7"]);
        assert_eq!(allowed.permit.action().seconds, 7);
        let over = at("2030-01-02T00:00:00Z");
        assert!(allow(&engagement(true), "192.0.2.7", echo(), over).is_err());
    }

    #[test]
    fn one_permitted_address_of_one_machine_is_asked() {
        for target in ["192.0.2.64", "192.0.2.99", "198.51.100.8", "198.51.100.9"] {
            assert!(judged(target, |_| {}).is_ok(), "{target}");
        }
        for (target, why) in [
            ("198.51.100.1", "outside"),
            ("127.0.0.1", "outside"),
            ("192.0.2.1", "an excluded address"),
            ("192.0.2.0", "broadcast"),
            ("192.0.2.63", "broadcast"),
            ("203.0.113.255", "broadcast"),
            ("224.0.0.1", "multicast"),
            ("239.255.255.250", "multicast"),
            ("255.255.255.255", "no address of a machine"),
            ("240.0.0.1", "no address of a machine"),
            ("0.0.0.1", "no address of a machine"),
            ("192.0.2.0/26", "one IPv4 address"),
            ("192.0.2.7,192.0.2.8", "one IPv4 address"),
            ("a.example", "one IPv4 address"),
            ("2001:db8::1", "one IPv4 address"),
            ("127.1", "one IPv4 address"),
            ("2130706433", "one IPv4 address"),
            ("-f", "one IPv4 address"),
            ("", "one IPv4 address"),
        ] {
            let said = judged(target, |_| {}).unwrap_err();
            assert!(said.contains(why), "{target}: {said}");
        }
        let left_out = judged("192.0.2.7", |echo| {
            echo.exclude = vec!["192.0.2.0/29".into()]
        });
        assert!(left_out.unwrap_err().contains("an excluded address"));
    }

    #[test]
    fn nothing_makes_it_a_flood() {
        type Change = fn(&mut Echo);
        let wrong: [(Change, &str); 5] = [
            (|echo| echo.count = 0, "1 to 10 as `count`"),
            (|echo| echo.count = 11, "1 to 10 as `count`"),
            (|echo| echo.interval = 0, "1 to 60 as `interval`"),
            (|echo| echo.interval = 61, "1 to 60 as `interval`"),
            (|echo| echo.size = 1025, "0 to 1024 as `size`"),
        ];
        for (change, why) in wrong {
            let said = judged("192.0.2.7", change).unwrap_err();
            assert!(said.contains(why), "{said}");
        }
        // Within the bounds, and longer than one run of this engagement may last.
        let long = judged("192.0.2.7", |echo| (echo.count, echo.interval) = (3, 60));
        assert!(long.is_err());
        let argv = judged("192.0.2.7", |echo| (echo.count, echo.size) = (10, 0))
            .unwrap()
            .argv();
        let wait = if cfg!(target_os = "macos") {
            "2000"
        } else {
            "2"
        };
        assert_eq!(
            argv.join(" "),
            format!("-n -c 10 -i 1 -s 0 -W {wait} 192.0.2.7")
        );
    }

    /// The cases of `lean/Check.lean` are answered as its model answers them.
    #[test]
    fn requests_are_judged_as_in_the_model() {
        let all = include_str!("../../../tests/proof-cases.json");
        let all: serde_json::Value = serde_json::from_str(all).unwrap();
        for case in all["echo"].as_array().unwrap() {
            let asked = &case["in"];
            let number = |name: &str| asked[name].as_u64().unwrap();
            let mut engagement = engagement(asked["icmp"].as_bool().unwrap());
            let networks = ["192.0.2.0/25", "0.0.0.0/8", "224.0.0.0/4"];
            engagement.targets = networks.map(String::from).into();
            engagement.seconds = 600;
            let echo = Echo {
                count: number("count"),
                interval: number("interval"),
                ..Echo::default()
            };
            let to = Ipv4Addr::from(number("address") as u32).to_string();
            let allowed = allow(&engagement, &to, echo, at(NOW));
            let told = allowed
                .ok()
                .map(|a| (a.echo.count, a.permit.action().seconds - WAIT - SPARE));
            assert_eq!(serde_json::json!(told), case["out"], "{case}");
        }
    }

    /// What is found in the output, and whether it was whole.
    fn read(text: &str) -> (Vec<String>, bool) {
        let mut answers = Answers::new(Target::parse("192.0.2.7").unwrap());
        let found = text.lines().flat_map(|line| answers.push(line));
        let found = found.map(|f| {
            assert_eq!(f.target.to_string(), "192.0.2.7");
            format!("{} {}", f.kind, f.title)
        });
        (found.collect(), answers.missing().is_none())
    }

    #[test]
    fn both_pings_are_read() {
        // The form of macOS 26, recorded on the loopback address with the address changed.
        let macos = "PING 192.0.2.7 (192.0.2.7): 56 data bytes\n\
            64 bytes from 192.0.2.7: icmp_seq=0 ttl=64 time=0.065 ms\n\
            64 bytes from 192.0.2.7: icmp_seq=1 ttl=64 time=0.086 ms\n\n\
            --- 192.0.2.7 ping statistics ---\n\
            2 packets transmitted, 2 packets received, 0.0% packet loss\n\
            round-trip min/avg/max/stddev = 0.065/0.075/0.086/0.011 ms\n";
        let both = ["echo-replies 2 of 2", "round-trip 0.065/0.075/0.086 ms"];
        assert_eq!(read(macos), (both.map(String::from).into(), true));
        let silent = "\n--- 192.0.2.7 ping statistics ---\n\
            1 packets transmitted, 0 packets received, 100.0% packet loss\n";
        assert_eq!(read(silent), (vec!["echo-replies 0 of 1".into()], true));
        // The forms that the source of iputils prints.
        let linux = "PING 192.0.2.7 (192.0.2.7) 56(84) bytes of data.\n\
            64 bytes from 192.0.2.7: icmp_seq=1 ttl=64 time=0.031 ms\n\
            64 bytes from 192.0.2.7: icmp_seq=1 ttl=64 time=0.040 ms (DUP!)\n\
            From 192.0.2.9 icmp_seq=2 Destination Host Unreachable\n\
            From 192.0.2.9: icmp_seq=3 Redirect Host(New nexthop: 192.0.2.8)\n\n\
            --- 192.0.2.7 ping statistics ---\n\
            3 packets transmitted, 1 received, +1 duplicates, +1 errors, 66.6667% packet loss, time 2003ms\n\
            rtt min/avg/max/mdev = 0.031/0.035/0.040/0.004 ms\n";
        let wanted = [
            "icmp-error 192.0.2.9: Destination Host Unreachable",
            "icmp-error 192.0.2.9: Redirect Host(New nexthop: 192.0.2.8)",
            "echo-replies 1 of 3",
            "round-trip 0.031/0.035/0.040 ms",
        ];
        assert_eq!(read(linux), (wanted.map(String::from).into(), true));
    }

    #[test]
    fn what_another_machine_says_is_told_as_its_own() {
        let (found, whole) = read(
            "64 bytes from 192.0.2.8: icmp_seq=0 ttl=64 time=0.1 ms\n\
             36 bytes from 192.0.2.9: Time to live exceeded\u{1b}[2J\n",
        );
        let wanted = [
            "other-answer 192.0.2.8",
            "icmp-error 192.0.2.9: Time to live exceeded[2J",
        ];
        assert_eq!(found, wanted);
        assert!(!whole);
        for line in [
            "",
            "Request timeout for icmp_seq 0",
            "x bytes from 192.0.2.8: icmp_seq=0",
            "64 bytes from 192.0.2.8",
            "64 bytes from a.example: icmp_seq=0",
            "From 192.0.2.9",
            "From 192.0.2.9 icmp_seq=2",
            "x packets transmitted, 1 received, 0% packet loss",
            "1 packets transmitted, 1 received",
            "1 packets transmitted, x received, 0% packet loss",
            "1 packets transmitted, 1 lost, 0% packet loss",
            "rtt min/avg/max/mdev = 1/2/3",
            "rtt min/avg/max/mdev = 1/x/3/4 ms",
            "other = 1/2/3/4 ms",
            "rtt min/avg/max/mdev = none",
        ] {
            assert_eq!(read(line), (vec![], false), "{line}");
        }
        let long = format!("36 bytes from 192.0.2.9: {}", "a".repeat(900));
        assert_eq!(read(&long).0[0].len(), "icmp-error ".len() + LONGEST);
    }
}
