---
schema: adr/v1
id: adr-0034
kind: adr
title: "ping asks one machine a few times, with a grant for ICMP"
status: proposed
date: 2027-01-02
tags:
  - arsenal
  - engagement
  - safety
provenance:
  origin: authored
---

# ADR 0034: ping asks one machine a few times, with a grant for ICMP

The owner decided on 2027-01-01 (issue #107) that ping needs an explicit grant and that an engagement gets one for ICMP.
It is built on [ADR 0033](0033-curl-asks-one-permitted-address-for-one-page.md), which gave pages a grant of their own.

An echo request looks harmless. Sent fast it is a flood, and sent to the address of a network it has one answer from each
machine there. The ping of macOS lets every user send one each 2 milliseconds, and takes a broadcast address without a
question. So what is harmless has to be made so here.

## Decision

### The grant

- **The engagement gets a field of its own, `icmp = true`.** Without it ping starts nothing. ICMP has no port, so an
  engagement that lists addresses and ports does not speak of it, and a network in `targets` alone does not imply it.
- **The permit for it is of no use to a scan.** It holds no port, and the comparison with the plan of a scanner refuses each
  port that is not in the permit. `ports` of the engagement has to be written as before and is not asked.
- `targets`, `exclude`, the time and the end of the engagement hold as for a scan, `modes.elevated` is needed, and the run
  waits for its turn with the other active programs.
- The field is for echo requests. Other kinds of ICMP need a decision of their own.

### One machine

- **One IPv4 address for each run**, no name, no network and no list. A name can be asked about with `dig` before.
- **Refused, also where the engagement holds it:** multicast addresses (224.0.0.0 to 239.255.255.255), everything above them, with the
  broadcast address of the own network, and everything that begins with 0.
- **Refused as the address of a network or its broadcast:** an address whose last number is 0 or 255, and the first and the last
  address of each network that the engagement writes with a slash, unless it has only two. In a network larger than /24 some machines
  do have such a number. They are refused too, since the opposite mistake would be worse.
- **What stays open:** the mask of a network is not known from outside. If the client writes a /24 and runs it as two /25, the
  broadcast address in the middle is not recognised. Linux refuses it on an attached network, macOS does not, and routers
  usually do not pass it on. When another address answers than the one that was asked, the reader says so, as `other-answer`.

### Bounds

| What | Bound | Unless given |
| --- | --- | --- |
| Requests | 1 to 10 | 3 |
| Seconds between two | 1 to 60, whole | 1 |
| Bytes in one | 0 to 1024 | 56 |
| Time for an answer | 2 seconds | fixed |

- **The rate is one packet a second at most**, which is the least that an engagement can permit, so nobody gives a rate.
- **weapon computes the time of the run** from these numbers, with 5 seconds more. It has to fit the engagement, and weapon
  ends the run after it. Nobody gives it.

### The command line

`ping -n -c COUNT -i SECONDS -s BYTES -W WAIT ADDRESS`, the same on both systems but for `-W`: macOS reads milliseconds, Linux
seconds. `-n` keeps ping from asking a name server who answered.

Everything else is left out, each with its reason in the catalog. Many letters differ: `-b` allows broadcast on Linux and names an interface on
macOS, `-A` is close to a flood on Linux and a sound on macOS, `-t` is a number of hops on Linux and a time on macOS. So a letter is judged by
the worse of its two meanings. Left out are what floods (`-f`, `-l`, `-A`), what reaches many (`-b`, `-L`, `-T`), what changes the
sender or the way (`-I`, `-S`, `-B`, `-r`, `-R`, `-m`, `-t`), other questions than an echo (`-M`, `-N`), sweeps of sizes (`-G`, `-g`, `-h`), patterns
(`-p`), and the forms of output that the reader does not know.

### What is read

- `echo-replies`: how many of the requests were answered, such as `2 of 3`, from the summary.
- `round-trip`: the shortest, the usual and the longest way in milliseconds.
- `icmp-error`: what a machine on the way said, with its address.
- `other-answer`: an address that answered in the place of the one asked.

Without the summary the run is not whole. ping gets `LC_ALL=C`, because that of Linux translates its output.

No answer does not say that the machine is off: many drop echo requests. The help says so.

### Exit codes

The two systems differ. On macOS 2 means that nobody answered, and 64 to 78 are errors. On Linux 1 means that nobody answered, and 2 is an
error. The finding `echo-replies` says it the same way on both.

### Who may ask

Only the command line. Like curl, ping is an active program without ports, and the operation `scan` has no place for it. So it is refused
as a scanner, over HTTP, MCP and Rhai. To open it needs a decision of its own.

### The model

`lean/Weapon/Ping.lean`: without the grant nothing is sent; the address that is asked was permitted, is not excluded, is below the multicast
addresses and no end of a network; a run sends at most 10 requests, and never more than one for each second that began. That ping keeps
to `-c` and `-i` is a fact about ping, which a test tries on the loopback address.

## Consequences

- Finding out which machines of a network are up is not what this does. That would be a sweep, and needs bounds of its own.
- The ping of BusyBox and that of other systems were not looked at.

## Tried

The ping of macOS 26.5 against the loopback address, on 2027-01-02: two requests a second apart, an address of the same network where nobody
answers (exit code 2), and a count of 0 (exit code 64). That of Linux was not run: its words, its output and its exit codes are from the manual and the
source of iputils.
