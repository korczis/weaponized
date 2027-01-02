---
id: project.a-case-says-what-it-rests-on
version: 1
kind: rule
title: A case says what it rests on
description: Every statement of a case cites a place that exists, a run that did not see everything is never told as nothing found, a correction keeps what it corrects, and no text of a client stands in the audit log.
statement: Never add a kind of statement, a reader, a service or a report that shows something without its source, its review and its limits, that turns an incomplete run into an empty result, that rewrites a line of a journal, or that writes a text of a client into the audit log.
status: active
class: blocking
depends_on: [project.refusals-are-logged-and-doors-closed@1, project.weak-evidence-stays-weak@1, project.nothing-private-is-published@1]
tags: [cases, evidence, privacy]
---

# Rationale

A report is read by someone who cannot ask the program. If "the register did not answer" is printed as
"no record", or a guess stands beside a document without a word, the client decides on something that
nobody knows. ADR 0018 says how a case is kept.

# Required behaviour

- A new kind stands in `KINDS` of `crates/weapon-cases/src/item.rs` with the facts it needs and whether it cites.
  The form, the check, the words of the console and the tables of the documents follow from it.
- A run ends with one of the outcomes in `outcome.rs`. Only `found` and `nothing_found` are whole, and several
  runs are whole together only when each is.
- An artifact is kept as it came. What is read out of it is another artifact that names its run.
- A link that rests on a shared name, address, country or domain is a candidate and cannot be confirmed.
- A line of a journal is never changed. A new form of a line gets a new version, and
  `crates/weapon-cases/tests/form-1` stays readable.
- A typed name is a claim. Who showed a token of their own stands beside it, and an agent is no second person beside the one it acts for.
- That something ran, that it was kept and that it was confirmed are told as three results. A lost answer is never told as an empty one.
- How an image or a recording came to be is the word of a person, with what its kind cannot show. It is never read out of the file.
- A file is taken over by its plain name from the folder `intake`, and no program gets the file that the case keeps.
- A working copy has a name only when its hash is the one that was verified. A part that a program left behind is removed, and no handling stands for it.
- An image of a medium is taken only when a person at the command line starts the plan that was shown. HTTP, MCP and Rhai get the plan
  without the hash that starts it. What was cut or failed, or what the verification did not find, is never an image. A run is entered as `found` when the case holds
  what it made, and a verification that did not end is not told as one that failed (ADR 0032).
- A key of `[[key]]` goes to a program on its standard input and nowhere else. A case and the log hold its name, and a name that the configuration
  does not know is neither repeated nor logged. One key is tried once, the ground for it is the word of
  the caller, and content is kept only when its format found it unchanged or can say nothing, which the answer then tells. Nothing is judged by what a program did not say when not all of its words were read. A content gets its name after the case knows of it.
- An export is called whole only when a reference from outside confirms its last line and nothing was left out. `weapon-verify` takes no code from the crates that write exports.
- An action is performed or verified only with a place that shows it.
- A service is a file in `crates/weapon-cases/packs` with its limits, in both languages, and every operation it needs exists.
- A register of a service says who gets an answer, what it shows and what it leaves out. A required one that was not asked about
  everyone keeps the case open, and one that the people show only to each other is refused (ADR 0024).
- The view Cases of the console (`crates/weapon/assets/desk.js`) names no kind, state, outcome or service. It gets them with their words
  from `weapon_cases::report::words` and builds its forms from the schemas of the operations. A citation is a link to its place.
- The audit log holds ids, hashes and counts of a case. A new field of an operation that can hold a text of a client is hashed there.
- The cases of the tests and the site are constructed, and say so.

The features this rule binds: [Cases](../../features/cases.md), [Audit log](../../features/audit-log.md).

# Failure behaviour

`cargo test` fails when one of the tests below does, and `scripts/lean.sh` when a model changes. No check judges
whether a statement is true or a review was careful.

# Verification

```sh
cargo test -p weapon-cases -p weapon-verify -p weapon-core
cargo test -p weapon --test cases --test who --test evidence --test images --test taking
bash scripts/lean.sh
```

```json
{
  "gates": ["coverage", "lean", "site-browser"],
  "tests": [
    "crates/weapon-cases/tests/cases.rs::a_statement_stands_on_what_is_there",
    "crates/weapon-cases/tests/cases.rs::a_source_that_did_not_answer_is_told_from_one_without_a_record",
    "crates/weapon-cases/tests/cases.rs::a_secret_leaves_in_no_line_and_in_no_cut",
    "crates/weapon-cases/tests/cases.rs::a_journal_that_is_gone_is_an_error",
    "crates/weapon-cases/tests/cases.rs::a_correction_keeps_what_it_corrects",
    "crates/weapon-cases/tests/cases.rs::a_shared_name_stays_a_candidate",
    "crates/weapon-cases/tests/cases.rs::an_action_is_verified_by_evidence_only",
    "crates/weapon-cases/tests/cases.rs::a_case_of_the_first_form_is_read_for_ever",
    "crates/weapon-cases/tests/cases.rs::every_service_can_be_followed",
    "crates/weapon-cases/tests/cases.rs::a_register_is_asked_about_each_of_the_two",
    "crates/weapon-cases/src/report.rs::a_page_gets_every_word_and_every_way_of_a_review",
    "tests/desk-suite.mjs",
    "crates/weapon-cases/src/outcome.rs::a_part_never_becomes_the_whole",
    "crates/weapon-cases/tests/proof_cases.rs::a_review_leads_where_its_model_says",
    "crates/weapon/tests/who.rs::whoever_shows_their_own_token_is_named_on_every_surface",
    "crates/weapon/tests/evidence.rs::an_operation_becomes_an_export_that_its_recipient_verifies_without_weapon",
    "crates/weapon/tests/evidence.rs::a_failure_of_one_part_is_told_and_is_no_failure_of_another",
    "crates/weapon-verify/tests/verify.rs::an_export_that_agrees_with_itself_proves_nothing_without_a_reference",
    "crates/weapon-verify/tests/verify.rs::whatever_was_changed_is_found",
    "crates/weapon/tests/images.rs::an_image_is_taken_over_verified_and_copied_through_every_door",
    "crates/weapon/tests/images.rs::what_is_wrong_with_an_image_is_told_apart_and_no_copy_is_made_of_it",
    "crates/weapon/tests/images.rs::a_segment_that_is_not_there_is_named",
    "crates/weapon/tests/images.rs::no_part_of_a_copy_is_ever_told_as_the_whole",
    "crates/weapon/tests/images.rs::a_recording_is_read_on_a_copy_and_says_what_it_lost",
    "crates/weapon/tests/images.rs::nothing_is_taken_that_was_not_put_there_for_it",
    "crates/weapon/tests/taking.rs::every_door_shows_the_plan_and_only_a_person_at_the_command_line_starts_it",
    "crates/weapon/tests/taking.rs::what_changed_since_it_was_shown_is_not_started",
    "crates/weapon/tests/taking.rs::a_start_that_ends_otherwise_leaves_no_image_and_says_which_end_it_was",
    "crates/weapon/tests/taking.rs::a_medium_that_the_user_may_not_read_is_told_as_that",
    "crates/weapon/tests/taking.rs::a_person_stops_it_and_nothing_of_it_is_an_image",
    "crates/weapon/tests/taking.rs::an_agent_with_a_token_of_its_own_starts_nothing_at_the_command_line",
    "crates/weapon/tests/taking.rs::a_file_is_opened_with_a_named_key_through_every_door_and_the_key_is_written_nowhere",
    "crates/weapon/tests/taking.rs::every_other_end_is_told_apart_and_nothing_of_it_is_kept",
    "crates/weapon-cases/tests/proof_cases.rs::an_acquisition_is_judged_and_taken_as_its_model_says",
    "crates/weapon-cases/tests/proof_cases.rs::an_encrypted_file_is_judged_as_its_model_says",
    "crates/weapon-cases/src/acquisition.rs::each_kind_has_to_say_what_it_cannot_show",
    "crates/weapon-cases/tests/proof_cases.rs::an_image_is_judged_as_its_model_says",
    "crates/weapon/tests/cases.rs::one_case_goes_through_every_surface",
    "crates/weapon-core/src/cases.rs::a_service_needs_only_operations_that_exist"
  ]
}
```
