//! The command line of one request, tried with the real curl against a server on the loopback address. No
//! name server is asked: each test says itself where a name leads.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener};
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;

use chrono::Utc;
use serde_json::json;
use weapon_arsenal::page::{allow, Allowed, Head, Page};
use weapon_arsenal::{Limits, Reader};
use weapon_core::engagement::Engagement;

/// Answers one request with `answer`, and gives back what it was asked.
fn server(answer: Vec<u8>) -> (u16, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut asked = String::new();
        let mut lines = BufReader::new(stream.try_clone().unwrap());
        while lines.read_line(&mut asked).unwrap() > 2 {}
        // A client that has enough closes before it read everything.
        let _ = stream.write_all(&answer);
        asked
    });
    (port, served)
}

fn allowed(text: &str, port: u16, head: bool) -> Allowed {
    let engagement: Engagement = serde_json::from_value(json!({
        "reference": "loopback", "targets": ["127.0.0.1"], "ports": port.to_string(),
        "http": port.to_string(), "rate": 1_000_000, "seconds": 20,
        "expires": Utc::now() + chrono::TimeDelta::hours(1)
    }))
    .unwrap();
    let limits = Limits {
        ports: String::new(),
        rate: 1_000_000,
        seconds: 20,
        exclude: vec![],
    };
    let here: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
    let page = Page::parse(text).unwrap();
    allow(&engagement, page, head, &limits, Utc::now(), |_| Ok(here)).unwrap()
}

/// What curl does in a home and with variables that try to send it elsewhere.
fn curl(allowed: &Allowed, home: &std::path::Path) -> Output {
    let path = std::env::var_os("PATH").unwrap();
    let mut command = Command::new("curl");
    command.env_clear().env("PATH", path).env("HOME", home);
    command.args(allowed.argv()).output().unwrap()
}

fn desk(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("weapon-page-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// What the reader finds in an output.
fn found(out: &Output) -> (Vec<String>, Option<&'static str>) {
    let mut head = Head::new(weapon_arsenal::Target::parse("name.invalid").unwrap());
    let text = String::from_utf8_lossy(&out.stdout);
    let all = text.lines().flat_map(|line| head.push(line));
    let all = all.map(|f| format!("{} {}", f.kind, f.title)).collect();
    (all, head.missing())
}

#[test]
fn a_name_leads_where_weapon_says_and_nowhere_else() {
    let answer = "HTTP/1.1 200 OK\r\nServer: here\r\nContent-Length: 9\r\n\r\n{\"a\": 1}\n";
    let (port, served) = server(answer.into());
    let home = desk("name");
    // A file of curl that would send the request to another place and into a file.
    std::fs::write(
        home.join(".curlrc"),
        "proxy = http://127.0.0.1:1\noutput = taken\nheader = \"X-From: curlrc\"\n",
    )
    .unwrap();
    std::fs::write(home.join(".netrc"), "default login me password s3cret\n").unwrap();
    // Nobody can find this name, so an answer shows that it was not asked for.
    let allowed = allowed(
        &format!("http://name.invalid:{port}/a/../b?q=%41"),
        port,
        false,
    );
    let out = curl(&allowed, &home);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let asked = served.join().unwrap();
    let wanted = format!(
        "GET /a/../b?q=%41 HTTP/1.1\r\nHost: name.invalid:{port}\r\nUser-Agent: weapon\r\nAccept: */*\r\n\r\n"
    );
    assert_eq!(asked, wanted);
    let (findings, missing) = found(&out);
    assert_eq!(findings, ["http-status 200", "server-software here"]);
    assert_eq!(missing, None);
    assert!(out.stdout.ends_with(b"{\"a\": 1}\n"));
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_redirect_is_told_and_not_followed() {
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    let there = other.local_addr().unwrap();
    let answer =
        format!("HTTP/1.1 302 Found\r\nLocation: http://{there}/\r\nContent-Length: 0\r\n\r\n");
    let (port, served) = server(answer.into());
    let out = curl(
        &allowed(&format!("http://name.invalid:{port}/"), port, false),
        &desk("go"),
    );
    served.join().unwrap();
    assert!(out.status.success());
    let (findings, _) = found(&out);
    assert_eq!(
        findings,
        [
            "http-status 302".into(),
            format!("leads-to http://{there}/")
        ]
    );
    assert!(other.accept().is_err(), "the redirect was followed");
}

#[test]
fn only_the_head_can_be_asked_for() {
    let (port, served) = server(b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\n".into());
    let out = curl(
        &allowed(&format!("http://name.invalid:{port}/"), port, true),
        &desk("head"),
    );
    assert!(served.join().unwrap().starts_with("HEAD / HTTP/1.1"));
    assert!(out.status.success());
    assert_eq!(found(&out), (vec!["http-status 404".to_string()], None));
}

#[test]
fn a_packed_answer_stays_packed_and_a_large_one_is_not_begun() {
    // What gzip makes of nothing, for a program that was told to unpack.
    let packed = b"\x1f\x8b\x08\0\0\0\0\0\0\x03\x03\0\0\0\0\0\0\0\0\0";
    let mut answer =
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 20\r\n\r\n".to_vec();
    answer.extend(packed);
    let (port, served) = server(answer);
    let out = curl(
        &allowed(&format!("http://name.invalid:{port}/"), port, false),
        &desk("gz"),
    );
    assert!(!served
        .join()
        .unwrap()
        .to_lowercase()
        .contains("accept-encoding"));
    assert!(out.status.success());
    assert!(out.stdout.ends_with(packed));

    let (port, served) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\n\r\nx".into());
    let out = curl(
        &allowed(&format!("http://name.invalid:{port}/"), port, false),
        &desk("big"),
    );
    served.join().unwrap();
    assert_eq!(out.status.code(), Some(63));
}

#[test]
fn a_certificate_nobody_vouches_for_is_refused() {
    let dir = desk("tls");
    let openssl = |args: &[&str]| {
        let mut command = Command::new("openssl");
        command.args(args).current_dir(&dir).stderr(Stdio::null());
        command
    };
    let made = openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "key",
        "-out",
        "cert",
        "-days",
        "1",
        "-subj",
        "/CN=name.invalid",
    ]);
    assert!({ made }.status().unwrap().success());
    let mut serves = openssl(&[
        "s_server",
        "-accept",
        "127.0.0.1:0",
        "-cert",
        "cert",
        "-key",
        "key",
        "-www",
    ]);
    let mut serves = serves
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut told = BufReader::new(serves.stdout.take().unwrap());
    let mut line = String::new();
    while !line.starts_with("ACCEPT") {
        line.clear();
        assert!(
            told.read_line(&mut line).unwrap() > 0,
            "openssl tells no port"
        );
    }
    let port = line.trim().rsplit(':').next().unwrap().parse().unwrap();
    let out = curl(
        &allowed(&format!("https://name.invalid:{port}/"), port, false),
        &dir,
    );
    serves.kill().unwrap();
    serves.wait().unwrap();
    let _ = told.read_to_end(&mut Vec::new());
    assert_eq!(
        out.status.code(),
        Some(60),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}
