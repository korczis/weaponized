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
- **Everybody may see the plan, and only a person starts it.** The plan tells the program, the sectors, the room and the time. HTTP, MCP and Rhai
  get that and no more. The command line also shows the hash of the plan and where the program lies, and starts it with that hash. Another medium, size, range,
  program, version or word is another plan. Who shows the token of an agent or a service there is refused too.
- **The hash goes to nobody who cannot use it.** It covers the path of the medium, and everything else in it is shown. A path such as `/dev/disk4s2` would be found
  from it in a few hundred guesses, and no caller learns the path.
- **weapon takes no higher right.** When the user may not read the device, that is the answer.
- **A new folder for each run**, so nothing that is there is written over.
- **What the program printed decides.** An image is taken when the program said that it succeeded and told a hash, the medium was as large as shown, and `ewfverify` then read as many
  bytes as were asked for and found that hash. `read_errors` comes from the program. How the medium was protected is the word of a person. A verification that was stopped, was too slow or is not
  installed is told as that, and not as one that failed.
- **Only all of a device is an image of a whole medium.** A part of it, a partition or a file is an export of chosen data, and somebody has to say whether it changed
  meanwhile. Linux tells a partition under the number of the device, macOS only by its name. Where neither tells it, the plan and the record say "the device that was
  named", and not that it is a whole medium.
- **The case holds all of an image or nothing of it.** First the files and the record get their place on the disk. Then the journal gets its lines with one write: the files,
  the run that made them, and last the record that makes an image of them. If the disk is full or somebody stops weapon before that, what was placed is removed, and the journal
  tells that end and no artifact.
- **What was stopped is not an image.** The case keeps that it was tried and how it ended, and the files are deleted.
- **A key is used and not looked for.** One key is tried once. The caller says on what ground it may be used, and the case keeps that as their word. The key goes
  to the program on its standard input. Only its name is written down. When nothing has that name, it is neither repeated nor logged, not even as a hash: people write the key itself there.
- **The content gets a name when the format said that it is unchanged.** A PDF cannot say that, and then the answer says so. What a program had to mend is not kept.
  The case is told first and the content gets its name after that, so no content lies under a name that no case knows of.
- **A message may open with each of several keys.** `gpg` then tells also of the one that did not fit, and what it says at the end decides. A file that holds more than one message is
  refused as `several`, whichever of them the key opens.
- **What was not read says nothing.** weapon reads the first 1 MiB of what a program says beside its content. When there was more, the state is `unreadable`, and never
  "not encrypted" because a line was not found. A line of the status counts by its exact words: a message carries a name that its sender chose, and that can look like a word of `gpg`.
- **A program that did not open the file is quoted.** The answer and the run tell its exit code and the first line that it wrote for people, short and without control characters. Nothing is
  judged by that line, because it can hold what a sender chose. If the key stood in it, the line would not be told.
- **A content has a most size**, `most_opened`, 4 GiB unless set. Three hundred bytes can hold hundreds of megabytes.

The models are `lean/Weapon/Taking.lean` and `lean/Weapon/Opening.lean`. They prove the judgement over what was read: nothing cut or failed is taken, and no content is
kept unless its format said that it is unchanged or can say nothing. They do not prove that the words of the programs were read right. Tests with recorded answers show that.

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
- What weapon itself starts for a caller, with `exec`, `sh()`, a script or a recipe, carries the variable `WEAPON_CHILD`, and a weapon that finds it starts no acquisition. That
  prevents an accident and stops no attacker: whoever runs a command there can take the variable away. A joined server gets only the variables that its entry names, so it does not carry it.
- **A medium that is exchanged for another one of the same size is not noticed** between the plan and the start. Whoever starts it has to look which medium is connected.
- **A program that is exchanged for another one of the same version is not noticed** either, when it lies at the same place. The plan shows at the command line where it lies.
- Ctrl-C and a terminal that closes stop the program first, and the case says so. A program can hang where no signal reaches it, on a medium that is broken. So a second Ctrl-C ends weapon at
  once and kills the program if it can be killed. Then the case does not say that it was tried; the audit log holds the start without an end. A weapon that is killed otherwise leaves what it had written in a hidden folder beside the log: a part of an
  image, or of the decrypted content. weapon deletes it when it next opens the cases of this log, not before. Only the user of weapon can read the folder, and deleting it
  does not wipe the medium under it. The folder is held by a lock while it is used, so what another weapon writes there stays. On a file system without such locks nothing is deleted.
- **A weapon that is killed while the case takes an image** can leave files in the case that no line names. They take room, and no view shows them. Taking the same image again uses their
  place, and `weapon case forget` deletes them with the case. weapon does not remove them by itself: after a journal was shortened, the same rule would delete evidence. When the power fails in the one
  write, the first of its lines can stand alone. Then the case has files without a record, which are never told as an image.
- **Opening can fill the disk.** `most_opened` bounds one content, and every call makes another copy, as `working_copy` does. weapon stops when only its reserve is free, and who may open files
  there can use the rest up. The copies are for the operator to delete.
- Words behind the end of an armored message or of a PDF are not in the content, and the limits of the answer say so. A PDF with a password for its owner alone opens without one; with a wrong
  key the state is `wrong_key`, and the answer names that possibility.
- A weapon that is killed between the entry and the name leaves a case that tells of a copy which is not there. The other order would leave content that nobody knows of.
- A file that was changed or cut near its beginning looks to `gpg` like a wrong key. The answer names both.
- A key stands in the environment of weapon while it runs, and whoever has that account can read it there.
- macOS tells no size of a device, so weapon looks for its end by reading a few blocks.

## Held by

Rule `project.a-case-says-what-it-rests-on`, `crates/weapon/tests/taking.rs` and the tests beside the code. The last two tests there run the real
`ewfacquire`, `gpg` and `qpdf` in `scripts/neighbours.sh`, on files that they construct. The lines about unreadable sectors follow the words that stand in
the program: no medium with such a sector was at hand.
