---
schema: adr/v1
id: adr-0032
kind: adr
title: "A person starts an acquisition, and a key that was given is used once"
status: accepted
date: 2027-01-02
tags:
  - cases
  - evidence
  - safety
provenance:
  origin: authored
---

# ADR 0032: taking an image, and opening an encrypted file

Builds on ADR 0021 and 0025. Issue #93 asks for the two parts that ADR 0025 left open: taking an image of a medium, and opening what is encrypted with a
key that somebody may use.

## The question

`ewfacquire` overwrites a file that is there and ends with 0. When it is stopped it leaves an image behind that looks like one. It tells the size of the whole
medium also when it read a part. `gpg` writes out a whole message and says only then that it was changed, and `qpdf` mends a damaged PDF and hands it
on. How does weapon use them, so that nobody reads a medium by accident, takes a part for the whole, or finds a key in a log?

## Decision

- **Two operations more in the one table**: `acquire` and `open_encrypted`.
- **The operator names the media and the keys.** `[[medium]]` gives a name to a path, and `[[key]]` gives one to a variable of the environment. Both are
  empty by default. A caller gives the name and learns neither the path nor the variable.
- **Everybody may see the plan, and only a person starts it.** The plan tells the program, the sectors, the room, the time and where it goes. HTTP, MCP and Rhai
  get that and no more. The command line starts it, with the hash of the plan that was shown. Another medium, size, range, version or word is another plan. Who
  shows the token of an agent or a service there is refused too.
- **weapon takes no higher right.** When the user may not read the device, that is the answer.
- **A new folder for each run**, so nothing that is there is written over.
- **What the program printed decides.** An image is taken when the program said that it succeeded and told a hash, the medium was as large as shown, and `ewfverify` then read as many
  bytes as were asked for and found that hash. `read_errors` comes from the program. How the medium was protected is the word of a person.
- **Only all of a device is an image of a whole medium.** A part of it, or a file, is an export of chosen data, and somebody has to say whether it changed meanwhile.
- **What was stopped is not an image.** The case keeps that it was tried and how it ended, and the files are deleted.
- **A key is used and not looked for.** One key is tried once. The caller says on what ground it may be used, and the case keeps that as their word. The key goes
  to the program on its standard input. Only its name is written down.
- **The content gets a name when the format said that it is unchanged.** A PDF cannot say that, and then the answer says so. What a program had to mend is not kept.

The models are `lean/Weapon/Taking.lean` and `lean/Weapon/Opening.lean`. Nothing cut or failed is taken, and no content is kept unless its format said that it is
unchanged or can say nothing.

## Rejected

- **Going on where an acquisition stopped** (`ewfacquire -R`). The image would hold two moments, and one hash over both would hide that.
- **A start over HTTP or MCP with a second confirmation.** A program can confirm as well as it can ask.
- **The key as an argument, in a file, or in the request.** Every user of the machine reads arguments, files stay, and requests are logged.
- **The hash of a key in the case**, to show which one it was. A short password is found from its hash.
- **Private keys of OpenPGP.** The program would need the keyring of a person and its agent, with every other key in it. Whoever has the key opens the file.
- **LUKS and BitLocker.** They need the right to map devices, which is root, and weapon takes none.
- **Archives such as 7z.** Nobody asked yet. A format more is a row in the table and its judgement.
- **Guessing or removing a password.** The same program would open what nobody may open.

## What it costs

- Room for twice the medium, as if nothing compressed. The plan asks for it beforehand, so a start can be refused that would have fitted.
- **weapon cannot tell a person from a program in a shell.** "Only a person" means: only at the command line, and not with the token of an agent or a service. A program that
  runs under the account of the user and shows no token can start what the user can.
- **A medium that is exchanged for another one of the same size is not noticed** between the plan and the start. Whoever starts it has to look which medium is connected.
- A weapon that is killed leaves what it had written in a hidden folder beside the log, and that can be a part of the decrypted content. weapon deletes it when it next opens
  the cases of this log, not before. Only the user of weapon can read the folder, and deleting it does not wipe the medium under it.
- A file that was changed or cut near its beginning looks to `gpg` like a wrong key. The answer names both.
- A key stands in the environment of weapon while it runs, and whoever has that account can read it there.
- macOS tells no size of a device, so weapon looks for its end by reading a few blocks.

## Held by

Rule `project.a-case-says-what-it-rests-on`, `crates/weapon/tests/taking.rs` and the tests beside the code. The last two tests there run the real
`ewfacquire`, `gpg` and `qpdf` in `scripts/neighbours.sh`, on files that they construct. The lines about unreadable sectors follow the words that stand in
the program: no medium with such a sector was at hand.
