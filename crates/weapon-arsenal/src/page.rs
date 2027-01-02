//! One request for one page, as curl sends it: the address of the page, where its name leads, and
//! the head of the answer (ADR 0033).
//!
//! A name is asked for once, here. What it leads to is compared with the engagement and written on the
//! command line, so curl asks no name server and a later answer moves nothing. An address of a page has one
//! reading: whatever two programs could take for different hosts is refused, not repaired.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::mpsc::channel;
use std::time::Duration;

use chrono::{DateTime, Utc};
use weapon_core::engagement::{Action, Engagement, Permit, Planned};

use crate::parse::{Finding, Reader};
use crate::target::Target;
use crate::Limits;

/// The longest address of a page. It stands on a command line.
const LONGEST: usize = 2048;
/// The most bytes of an answer.
pub const LARGEST: u64 = 16 << 20;
/// How many bytes of an answer one permitted packet per second lets through each second. A segment holds
/// more, so curl acknowledges fewer packets than are permitted, on average.
const SEGMENT: u64 = 1024;
/// How long a name server has.
pub const NAMING: Duration = Duration::from_secs(5);
/// What may stand behind the host besides letters and digits. A percent sign needs two digits behind it.
const MARKS: &str = "-._~/?!$&'()*+,;=:@%";

/// The address of one page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    secure: bool,
    /// A host name in lower case, or one IPv4 address.
    host: Target,
    port: u16,
    /// From the slash on, without the question mark.
    path: String,
    query: Option<String>,
}

impl Page {
    /// Read the address of a page. A refusal never repeats it, since a query can hold a secret.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim_matches(' ');
        if text.len() > LONGEST {
            return Err(format!("the address of a page has at most {LONGEST} bytes"));
        }
        let (scheme, rest) = text.split_once("://").unwrap_or_default();
        let secure = match &*scheme.to_ascii_lowercase() {
            "http" => false,
            "https" => true,
            _ => return Err("the address of a page begins with http:// or https://".into()),
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (place, rest) = rest.split_at(end);
        if place.contains('@') {
            return Err("the address of a page holds no user and no password".into());
        }
        if rest.contains('#') {
            return Err("leave out `#` and what follows: no server gets it".into());
        }
        if !plain(rest) {
            return Err("write other characters of the address as %XX".into());
        }
        let (host, port) = match place.split_once(':') {
            Some((host, port)) => (host, number(port)),
            None => (place, Some(if secure { 443 } else { 80 })),
        };
        let port = port.ok_or("the port is a number from 1 to 65535")?;
        let (path, query) = match rest.split_once('?') {
            Some((path, query)) => (path, Some(query.to_string())),
            None => (rest, None),
        };
        Ok(Self {
            secure,
            host: one_host(host)?,
            port,
            path: if path.is_empty() { "/" } else { path }.into(),
            query,
        })
    }

    pub fn host(&self) -> &Target {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// As it may be logged: of a query only its length, because a query can hold a secret.
    pub fn logged(&self) -> String {
        let query = self.query.as_ref();
        let query = query.map(|query| format!("?[{} bytes]", query.len()));
        format!("{}{}", self.start(), query.unwrap_or_default())
    }

    fn start(&self) -> String {
        let (scheme, usual) = match self.secure {
            true => ("https", 443),
            false => ("http", 80),
        };
        let port = Some(self.port).filter(|port| *port != usual);
        let port = port.map(|port| format!(":{port}")).unwrap_or_default();
        format!("{scheme}://{}{port}{}", self.host, self.path)
    }
}

/// As it is asked for.
impl fmt::Display for Page {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let query = self.query.as_ref().map(|query| format!("?{query}"));
        write!(f, "{}{}", self.start(), query.unwrap_or_default())
    }
}

/// Whether nothing in it has to be written otherwise.
fn plain(text: &str) -> bool {
    let known = |c: char| c.is_ascii_alphanumeric() || MARKS.contains(c);
    let digits = |part: &str| {
        let two = part.as_bytes().get(..2);
        two.is_some_and(|two| two.iter().all(u8::is_ascii_hexdigit))
    };
    text.chars().all(known) && text.split('%').skip(1).all(digits)
}

/// A port in digits alone. `+80` and `080` are numbers to some programs and none to others.
fn number(text: &str) -> Option<u16> {
    let port = text.parse::<u16>().ok()?;
    (port > 0 && port.to_string() == text).then_some(port)
}

/// A name, or one address as four plain numbers. `2130706433`, `127.1` and `0x7f.1` are addresses to some
/// programs, so they are refused here and never reach a name server.
fn one_host(text: &str) -> Result<Target, String> {
    let wrong = "the host is a name in ASCII or one IPv4 address such as 192.0.2.1";
    match Target::parse(text) {
        Ok(Target::Name(name)) => Ok(Target::Name(name)),
        // A network is no host.
        Ok(ranges) if text.parse::<Ipv4Addr>().is_ok() => Ok(ranges),
        _ => Err(wrong.into()),
    }
}

/// Every address the host has, from the name server of this machine, which answers within [`NAMING`] or not at all.
pub fn addresses(host: &Target) -> Result<Vec<IpAddr>, String> {
    let host = host.to_string();
    let ask = move || Ok((host, 0).to_socket_addrs()?.map(|a| a.ip()).collect());
    answered(ask, NAMING)
}

/// What a name server says, while somebody waits. Nobody can stop the question, so it gets a thread.
fn answered(
    ask: impl FnOnce() -> io::Result<Vec<IpAddr>> + Send + 'static,
    within: Duration,
) -> Result<Vec<IpAddr>, String> {
    let (to, from) = channel();
    std::thread::spawn(move || to.send(ask()));
    let told = from.recv_timeout(within);
    let told = told.map_err(|_| "the name server did not answer in time".to_string())?;
    told.map_err(|e| format!("the name has no address: {e}"))
}

/// One request that was permitted. Only [`allow`] makes one.
#[derive(Debug)]
pub struct Allowed {
    pub permit: Permit,
    page: Page,
    /// The one address that is asked.
    at: Ipv4Addr,
    head: bool,
}

/// Judge one request. The engagement is asked for the port before the name server learns the name, and for each
/// address the name has after that. `named` is [`addresses`].
pub fn allow(
    engagement: &Engagement,
    page: Page,
    head: bool,
    limits: &Limits,
    now: DateTime<Utc>,
    named: impl FnOnce(&Target) -> Result<Vec<IpAddr>, String>,
) -> Result<Allowed, String> {
    let port = page.port.to_string();
    engagement.may_ask(&port, now)?;
    // An IPv4 address in the clothes of IPv6 is that address. An engagement can name no other one of
    // IPv6, and curl is told an IPv4 address, so those are not asked.
    let four = |ip: IpAddr| match ip.to_canonical() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    };
    let all: Vec<_> = named(&page.host)?.into_iter().filter_map(four).collect();
    let at = *all.first().ok_or("the host has no IPv4 address")?;
    let targets: Vec<_> = all.iter().map(Ipv4Addr::to_string).collect();
    let action = Action {
        targets: targets.clone(),
        exclude: limits.exclude.clone(),
        ports: port.clone(),
        rate: limits.rate,
        seconds: limits.seconds,
        offline: false,
    };
    // All of them, also those that are not asked: a host that is partly somebody else's is not the client's.
    let whole = |why: String| format!("{why}; each IPv4 address of the host has to be permitted");
    let permit = engagement.permit_page(action, now).map_err(whole)?;
    let planned = Planned {
        ranges: targets,
        ports: port,
        rate: limits.rate as f64,
        transmits: true,
        fingerprint: String::new(),
        steps: vec![],
    };
    permit.covers(&planned).map_err(whole)?;
    Ok(Allowed {
        permit,
        page,
        at,
        head,
    })
}

/// What stands before the values. `-q` has to be the first word, or curl reads `.curlrc`. Nothing here follows
/// a redirect, unpacks an answer or writes a file, and a test refuses a word that would.
const WORDS: [&str; 15] = [
    "-q",
    "--silent",
    "--show-error",
    "--globoff",
    "--path-as-is",
    "--noproxy",
    "*",
    "--proto",
    "=http,https",
    "--http1.1",
    "--tlsv1.2",
    "--user-agent",
    "weapon",
    "--include",
    "--ipv4",
];

impl Allowed {
    pub fn page(&self) -> &Page {
        &self.page
    }

    /// The words of curl. `--connect-to` with nothing before the address holds for every host and port,
    /// so there is no connection to another place, whatever curl reads in the address of the page.
    pub fn argv(&self) -> Vec<String> {
        let action = self.permit.action();
        let mut words: Vec<String> = WORDS.map(String::from).into();
        if self.head {
            words.push("--head".into());
        }
        let place = format!("::{}:{}", self.at, self.page.port);
        let values = [
            ("--connect-to", place),
            ("--max-time", action.seconds.to_string()),
            ("--max-filesize", LARGEST.to_string()),
            (
                "--limit-rate",
                action.rate.saturating_mul(SEGMENT).to_string(),
            ),
            ("--url", self.page.to_string()),
        ];
        words.extend(values.into_iter().flat_map(|(flag, v)| [flag.into(), v]));
        words
    }
}

/// Reads the head of an answer. The body is somebody's text and is never searched: one that holds
/// `HTTP/1.1 500` says nothing of the status.
#[derive(Debug)]
pub struct Head {
    about: Target,
    at: At,
}

/// Where in an answer the next line stands.
#[derive(Debug, PartialEq, Eq)]
enum At {
    /// Before the line with the status.
    Start,
    /// Among the lines of a head. One that only says to wait is followed by another.
    Lines {
        last: bool,
    },
    Body,
}

impl Head {
    pub fn new(about: Target) -> Self {
        Self {
            about,
            at: At::Start,
        }
    }

    fn says(&self, kind: &'static str, title: &str) -> Vec<Finding> {
        let title = title.trim();
        let shown = !title.is_empty() && !title.contains(char::is_control);
        let finding = shown.then(|| Finding {
            kind,
            target: self.about.clone(),
            title: title.chars().take(LONGEST).collect(),
        });
        finding.into_iter().collect()
    }
}

/// The three digits of `HTTP/1.1 200 OK`.
fn status(line: &str) -> Option<&str> {
    let mut words = line.strip_prefix("HTTP/")?.split(' ');
    let code = words.nth(1)?;
    (code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit())).then_some(code)
}

impl Reader for Head {
    fn push(&mut self, line: &str) -> Vec<Finding> {
        match self.at {
            At::Start => match status(line) {
                Some(code) => {
                    let last = !code.starts_with('1');
                    self.at = At::Lines { last };
                    self.says("http-status", if last { code } else { "" })
                }
                None => vec![],
            },
            At::Lines { last } if line.is_empty() => {
                self.at = if last { At::Body } else { At::Start };
                vec![]
            }
            At::Lines { last: true } => {
                let (name, value) = line.split_once(':').unwrap_or_default();
                match &*name.to_ascii_lowercase() {
                    "server" => self.says("server-software", value),
                    // Told and not followed.
                    "location" => self.says("leads-to", value),
                    _ => vec![],
                }
            }
            At::Lines { last: false } | At::Body => vec![],
        }
    }

    fn missing(&self) -> Option<&'static str> {
        (self.at != At::Body).then_some("the server gave no whole head of an answer")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2030-01-01T00:00:00Z";

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().unwrap()
    }

    fn engagement() -> Engagement {
        serde_json::from_value(serde_json::json!({
            "reference": "letter 7", "targets": ["192.0.2.0/24"], "exclude": ["192.0.2.1"],
            "ports": "80,443,8000-8099", "http": "443,8080", "rate": 100, "seconds": 60,
            "expires": "2030-01-02T00:00:00Z"
        }))
        .unwrap()
    }

    fn limits() -> Limits {
        Limits {
            ports: String::new(),
            rate: 10,
            seconds: 30,
            exclude: vec!["192.0.2.9".into()],
        }
    }

    fn page(text: &str) -> Page {
        Page::parse(text).unwrap()
    }

    /// Judge a page whose host has these addresses.
    fn judged(text: &str, all: &[&str]) -> Result<Allowed, String> {
        let all = all.iter().map(|a| a.parse().unwrap()).collect();
        allow(&engagement(), page(text), false, &limits(), at(NOW), |_| {
            Ok(all)
        })
    }

    #[test]
    fn an_address_is_written_as_it_is_understood() {
        for (text, asked, logged) in [
            ("http://Example.COM", "http://example.com/", ""),
            (" HTTPS://a.example:443/x ", "https://a.example/x", ""),
            ("https://a.example:80/", "https://a.example:80/", ""),
            (
                "http://192.0.2.7:8080/a/../b",
                "http://192.0.2.7:8080/a/../b",
                "",
            ),
            (
                "http://a.example?key=s%3Dx",
                "http://a.example/?key=s%3Dx",
                "http://a.example/?[9 bytes]",
            ),
            (
                "http://a.example/p?",
                "http://a.example/p?",
                "http://a.example/p?[0 bytes]",
            ),
            ("http://a.example/@b:c", "http://a.example/@b:c", ""),
        ] {
            let page = page(text);
            assert_eq!(page.to_string(), asked);
            assert_eq!(
                page.logged(),
                if logged.is_empty() { asked } else { logged }
            );
            assert_eq!(Page::parse(asked), Ok(page));
        }
        let page = page("https://a.example:8443/");
        assert_eq!(
            (page.port(), page.host().to_string()),
            (8443, "a.example".into())
        );
    }

    #[test]
    fn what_has_two_readings_is_refused_and_not_repeated() {
        let long = format!("http://a.example/s3cret{}", "a".repeat(LONGEST));
        for (text, why) in [
            (&*long, "at most 2048"),
            ("", "begins with"),
            ("a.example/s3cret", "begins with"),
            ("file:///s3cret", "begins with"),
            ("gopher://a.example/s3cret", "begins with"),
            ("-ohttp://a.example/s3cret", "begins with"),
            ("http://u:s3cret@192.0.2.7/", "no user"),
            ("http://a.example@192.0.2.7/s3cret", "no user"),
            ("http://a.example/#s3cret", "no server gets it"),
            ("http://a.example#@192.0.2.7/s3cret", "no server gets it"),
            ("http://a.example/s3cret x", "%XX"),
            ("http://a.example/s3cret\n-o", "%XX"),
            ("http://a.example/{s3cret,b}", "%XX"),
            ("http://a.example/[1-9]", "%XX"),
            ("http://a.example/s3cret\\", "%XX"),
            ("http://a.example/s3cret\u{e9}", "%XX"),
            ("http://a.example/s3cret%", "%XX"),
            ("http://a.example/s3cret%4", "%XX"),
            ("http://a.example/s3cret%4g", "%XX"),
            ("http://a.example:/s3cret", "the port"),
            ("http://a.example:0/", "the port"),
            ("http://a.example:+80/", "the port"),
            ("http://a.example:080/", "the port"),
            ("http://a.example:65536/", "the port"),
            ("http://a.example:80:81/", "the port"),
            ("http:///s3cret", "the host"),
            ("http://2130706433/", "the host"),
            ("http://127.1/", "the host"),
            ("http://0x7f000001/", "the host"),
            ("http://0177.0.0.1/", "the host"),
            ("http://192.0.2.0/24", ""),
            ("http://192.0.2.1-192.0.2.9/", "the host"),
            ("http://[::1]/", "the port"),
            ("http://[::ffff:192.0.2.7]/", "the port"),
            ("http://a.example./", "the host"),
            ("http://a.example\\@192.0.2.7/", "no user"),
            ("http://a.example\\.b/", "the host"),
            ("http://p\u{159}\u{ed}klad.example/", "the host"),
            ("http://-a.example/", "the host"),
        ] {
            match Page::parse(text) {
                // The slash ends the host, so this asks one address for a page of that name.
                Ok(page) => assert_eq!((why, page.path.as_str()), ("", "/24"), "{text}"),
                Err(said) => {
                    assert!(!why.is_empty() && said.contains(why), "{text}: {said}");
                    assert!(!said.contains("s3cret"), "{said}");
                }
            }
        }
    }

    #[test]
    fn every_address_of_the_host_has_to_be_permitted() {
        let allowed = judged(
            "https://a.example/",
            &["192.0.2.7", "192.0.2.8", "2001:db8::1"],
        );
        let allowed = allowed.unwrap();
        assert_eq!(allowed.at, Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(allowed.permit.action().targets, ["192.0.2.7", "192.0.2.8"]);
        assert_eq!(allowed.page().logged(), "https://a.example/");
        // The same address in the clothes of IPv6.
        assert!(judged("https://a.example/", &["::ffff:192.0.2.7"]).is_ok());
        for (all, why) in [
            (&["192.0.2.7", "198.51.100.1"][..], "each IPv4 address"),
            (&["198.51.100.1", "192.0.2.7"], "each IPv4 address"),
            (&["192.0.2.7", "::ffff:198.51.100.1"], "each IPv4 address"),
            (&["192.0.2.7", "192.0.2.1"], "an excluded address"),
            (&["192.0.2.9"], "an excluded address"),
            (&["127.0.0.1"], "each IPv4 address"),
            (&["2001:db8::1"], "no IPv4 address"),
            (&[], "no IPv4 address"),
        ] {
            let said = judged("https://a.example/", all).unwrap_err();
            assert!(said.contains(why), "{all:?}: {said}");
        }
    }

    /// The cases of `lean/Check.lean` are answered as its model answers them.
    #[test]
    fn a_page_is_judged_as_in_the_model() {
        let all = include_str!("../../../tests/proof-cases.json");
        let all: serde_json::Value = serde_json::from_str(all).unwrap();
        let ip = |x: &serde_json::Value| Ipv4Addr::from(x.as_u64().unwrap() as u32);
        for case in all["page"].as_array().unwrap() {
            let asked = &case["in"];
            let mut engagement = engagement();
            engagement.targets = vec!["0.0.0.10-0.0.0.20".into()];
            engagement.exclude = vec!["0.0.0.15".into()];
            engagement.ports = "80,443".into();
            let pages: Option<Vec<u16>> = serde_json::from_value(asked["pages"].clone()).unwrap();
            let text = |all: Vec<u16>| all.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
            engagement.http = pages.map(text);
            let named = asked["named"].as_array().unwrap().iter();
            let named = Ok(named.map(|x| IpAddr::V4(ip(x))).collect());
            let page = page(&format!("http://a.example:{}/", asked["port"]));
            let allowed = allow(&engagement, page, false, &limits(), at(NOW), |_| named);
            let wanted = case["out"].as_u64().map(|_| ip(&case["out"]));
            assert_eq!(allowed.ok().map(|a| a.at), wanted, "{case}");
        }
    }

    #[test]
    fn a_name_server_learns_no_name_that_could_not_be_asked_for() {
        let silent = |_: &Target| -> Result<Vec<IpAddr>, String> { panic!("it was asked") };
        let mut none = engagement();
        none.http = None;
        let over = at("2030-01-02T00:00:00Z");
        for (engagement, text, now, why) in [
            (none, "https://a.example/", at(NOW), "`http`"),
            (engagement(), "http://a.example/", at(NOW), "80"),
            (engagement(), "https://a.example/", over, "it ended"),
        ] {
            let told = std::panic::catch_unwind(|| {
                allow(&engagement, page(text), false, &limits(), now, silent).unwrap_err()
            });
            let said = told.unwrap();
            assert!(said.contains(why), "{said}");
        }
        let lost = |_: &Target| Err("no answer".to_string());
        let page = page("https://a.example/");
        let said = allow(&engagement(), page, false, &limits(), at(NOW), lost).unwrap_err();
        assert_eq!(said, "no answer");
    }

    #[test]
    fn the_words_of_curl_are_held() {
        let page = page("https://a.example:8080/x?a=b");
        let named = |_: &Target| Ok(vec!["192.0.2.7".parse().unwrap()]);
        let allowed = allow(&engagement(), page, true, &limits(), at(NOW), named).unwrap();
        let argv = allowed.argv();
        assert_eq!(argv[0], "-q");
        assert_eq!(argv[..15], WORDS);
        let rest = "--head --connect-to ::192.0.2.7:8080 --max-time 30 --max-filesize 16777216 \
                    --limit-rate 10240 --url https://a.example:8080/x?a=b";
        assert_eq!(argv[15..].join(" "), rest);
        for never in [
            "-L",
            "--location",
            "-k",
            "--insecure",
            "--compressed",
            "--tr-encoding",
            "-o",
            "-O",
            "-K",
            "--netrc",
            "-b",
            "-c",
            "-H",
            "-d",
            "-T",
            "-x",
            "-u",
        ] {
            assert!(!argv.iter().any(|word| word == never), "{never}");
        }
        let plain = judged("https://a.example/", &["192.0.2.7"]).unwrap().argv();
        assert!(!plain.contains(&"--head".to_string()));
    }

    #[test]
    fn a_name_server_has_its_time() {
        let host = Target::Ranges(vec![weapon_core::Ipv4Range::parse("192.0.2.7").unwrap()]);
        let own: Vec<IpAddr> = vec!["192.0.2.7".parse().unwrap()];
        assert_eq!(addresses(&host), Ok(own.clone()));
        let none = || Err(io::Error::other("not known"));
        let said = answered(none, NAMING).unwrap_err();
        assert_eq!(said, "the name has no address: not known");
        let (hold, held) = channel::<()>();
        let slow = move || {
            let _ = held.recv();
            Ok(own)
        };
        let said = answered(slow, Duration::ZERO).unwrap_err();
        assert!(said.contains("in time"), "{said}");
        drop(hold);
    }

    /// What is found in an answer, and whether its head was whole.
    fn read(text: &str) -> (Vec<String>, bool) {
        let mut head = Head::new(Target::Name("a.example".into()));
        let found = text.lines().flat_map(|line| head.push(line));
        let found = found.map(|f| {
            assert_eq!(f.target.to_string(), "a.example");
            format!("{} {}", f.kind, f.title)
        });
        (found.collect(), head.missing().is_none())
    }

    #[test]
    fn only_the_last_head_is_read() {
        let (found, whole) = read(
            "HTTP/1.1 100 Continue\nServer: early\n\nHTTP/1.1 302 Found\nSERVER: b/1\nlocation: \
             http://192.0.2.9/\nX-Other: c\nno header\nServer:\nServer: \u{1b}[2J\n\nHTTP/1.1 500 No\nServer: body\n",
        );
        let wanted = [
            "http-status 302",
            "server-software b/1",
            "leads-to http://192.0.2.9/",
        ];
        assert_eq!(found, wanted);
        assert!(whole);
        for text in [
            "",
            "HTTP/1.1 200 OK\nServer: b",
            "HTTP/1.1 100 Continue\n\n",
        ] {
            assert!(!read(text).1, "{text}");
        }
        for text in ["hello", "HTTP/1.1", "HTTP/1.1 2000 OK", "HTTP/1.1 20x OK"] {
            assert_eq!(read(text), (vec![], false), "{text}");
        }
        let long = format!("HTTP/1.1 200 OK\nServer: {}\n\n", "a".repeat(9000));
        assert_eq!(read(&long).0[1].len(), "server-software ".len() + LONGEST);
    }
}
