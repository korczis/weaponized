//! The command line of ping, tried with the real one against the loopback address and nothing else.

use std::process::Command;

use chrono::Utc;
use serde_json::json;
use weapon_arsenal::ping::{allow, Answers, Echo, ENVIRONMENT};
use weapon_arsenal::{Reader, Target};
use weapon_core::engagement::Engagement;

#[test]
fn the_loopback_address_answers_each_request() {
    let engagement: Engagement = serde_json::from_value(json!({
        "reference": "loopback", "targets": ["127.0.0.1"], "ports": "1", "icmp": true, "rate": 1,
        "seconds": 20, "expires": Utc::now() + chrono::TimeDelta::hours(1)
    }))
    .unwrap();
    let echo = Echo {
        count: 2,
        ..Echo::default()
    };
    let allowed = allow(&engagement, "127.0.0.1", echo, Utc::now()).unwrap();
    let begun = std::time::Instant::now();
    let mut ping = Command::new("ping");
    ping.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap());
    ping.envs([ENVIRONMENT]).args(allowed.argv());
    let out = ping.output().unwrap();
    let took = begun.elapsed().as_secs();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    // A second lies between the two, and the time that was permitted is enough.
    assert!(
        (1..=allowed.permit.action().seconds).contains(&took),
        "{took}"
    );
    let mut answers = Answers::new(Target::parse("127.0.0.1").unwrap());
    let text = String::from_utf8(out.stdout).unwrap();
    let found: Vec<_> = text.lines().flat_map(|line| answers.push(line)).collect();
    let kinds: Vec<_> = found.iter().map(|f| f.kind).collect();
    assert_eq!(kinds, ["echo-replies", "round-trip"], "{text}");
    assert_eq!(found[0].title, "2 of 2");
    assert_eq!(answers.missing(), None);
}
