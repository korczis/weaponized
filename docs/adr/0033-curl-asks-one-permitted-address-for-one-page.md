---
schema: adr/v1
id: adr-0033
kind: adr
title: "curl asks one permitted address for one page"
status: proposed
date: 2027-01-02
tags:
  - arsenal
  - engagement
  - safety
provenance:
  origin: authored
---

# ADR 0033: curl asks one permitted address for one page

The owner decided on 2027-01-01 (issue #107): "ping and curl need an explicit grant. [...] curl reaches only a
permitted address and port, without following redirects." The decision of 2027-01-02 that opens jq, git and ffmpeg
over MCP does not name curl.

curl is the first program of the arsenal that takes a name and sends to it. An engagement names addresses. Between
the two stands a name server, which can answer twice in two ways, and the address of a page, which two programs can
read in two ways. Both have been used to lead a checked request to an unchecked place.

## Decision

### The grant

- **The engagement gets a field of its own, `http`**: the TCP ports where a page may be asked for, such as
  `http = "80,443"`. Without it curl starts nothing. An engagement that was written before this says that addresses
  may be scanned, and a client who agreed to that did not agree that somebody reads pages.
- It opens nothing else. The port also has to stand in `ports`, the address in `targets` and not in `exclude`, and
  the time, the rate and the end of the engagement hold as for a scan. An older weapon refuses a file with the
  new field, because it refuses every field that it does not know.
- `modes.elevated` is needed as for nmap, and the run waits for its turn with the other active programs.

### Where a name leads

- **weapon asks for the name once**, compares what it gets and hands curl one address by `--connect-to ::ADDRESS:PORT`.
  With nothing before the address that holds for every host and every port, so curl asks no name server and has no
  second place to connect to. The name stays in the address of the page, so the server sees the right `Host` and the
  certificate is compared with the name.
- **Every IPv4 address of the name has to be permitted.** If one is not, or is excluded, nothing starts. Asking only
  the permitted ones was considered: a host that is partly somebody else's is not plainly the client's, and the operator can
  write the address in the place of the name.
- **IPv6 is not asked.** An engagement cannot name it (ADR 0003). A name that also has such addresses is asked at its IPv4
  address; one that has only those is refused. An IPv4 address written as IPv6 counts as the IPv4 address.
- **The name server learns a name only after** the grant, the port and the end of the engagement were looked at. It has
  five seconds.

### One reading of an address

The address of a page is read strictly and written anew. Refused, not repaired: another scheme than `http` and
`https`; a user or a password; `#` and what follows; every character that should stand as `%XX`, such as a blank, a
backslash, a bracket or a letter outside ASCII; a port with a sign or a zero before it; an IPv6 address; and a host that some
programs take for an address and others for a name, such as `2130706433`, `127.1` or `0x7f000001`. A refusal does not repeat the
address.

### What curl does and does not

- **GET, or HEAD with `head`.** No data, no upload, no other method.
- **No header from the caller.** curl sends `Host`, `Accept: */*` and `User-Agent: weapon`, so the owner of the
  server finds the requests in the log. A header is where tokens and cookies go, and each word of a command line is
  seen by the other users of this machine. A way for secrets is not built.
- **No redirect is followed.** Where it leads is told, as the finding `leads-to`. Whoever wants it asks anew and is judged anew.
- **Nothing beside the command line is read**: `-q` comes first, so there is no `.curlrc`. Its home is empty, so it
  finds no `.netrc`. Variables for a proxy and for certificates do not pass, and `--noproxy '*'` says it again.
- **Nothing is written** to a file, and there are no cookies.
- **The certificate is always checked**, from TLS 1.2 on, against the authorities of the machine. There is no option against
  it. A server with a certificate of its own ends with the exit code 60, which is itself a finding for a person.
- **Nothing is unpacked.** curl does not say that it can, and hands on what comes as it is. So a small answer cannot
  grow into a large one.

### Bounds

| What | Bound |
| --- | --- |
| Time | the seconds that were asked for, within the engagement; weapon ends the run, and curl has the same number |
| The answer | 16 MiB. An answer that says it is larger is not begun (exit code 63); any other is cut by weapon |
| Rate | 1024 bytes a second for each permitted packet a second. One request sends a few packets and then mostly acknowledges, and a segment usually holds more than that. It is an average over some seconds and no ceiling for each second, as `--max-rate` of nmap is |
| The address of the page | 2048 bytes |

### The log

It holds the scheme, the host, the port, the path and the length of the query, as `https://a.example/login?[17 bytes]`; the
address that was asked; the engagement, the exit code and the duration. It does not hold the query, which can hold a
token, and nothing of the answer. A secret in a path is logged: without the path nobody could
tell later what was asked for. The whole address is in the list of processes while curl runs.

### Who may ask

Only the command line, `weapon arsenal run curl`. An active program is asked over HTTP, MCP and Rhai only as a scanner
of the operation `scan` (`arsenal = [...]` in the configuration). That operation has networks and ports and no place for a page, so curl is
refused as a scanner. To open it needs a decision of its own. A job in the background is not kept either,
because its keeper would ask the name server a second time.

### The model

`lean/Weapon/Page.lean`: the address that is asked is one of those the name had, was permitted and is not excluded; one address
outside stops the request; without `http` nothing is asked for, whatever may be scanned; and `http` opens no port that `ports`
leaves out. That curl connects where `--connect-to` says is a fact about curl, and a test tries it.

## Consequences

- A test of a website needs the client's consent to one more line, and the refusal says which.
- A site behind a network that serves many clients is refused when one of its addresses is not in the engagement.
- Left out and not built: a login, other methods, headers, client certificates, an authority of the client's own, HTTP/2 and
  HTTP/3, IPv6, and more than one page in a run.

## Tried

With curl 8.7.1 (LibreSSL) of macOS, against a server on the loopback address, on 2027-01-02: a name that no name server knows
was asked at the address given by `--connect-to`; a redirect to another address made no connection there; a `.curlrc` with a proxy, an
output file and a header changed nothing; a packed answer came as it was; a certificate that nobody vouches for ended with 60.
