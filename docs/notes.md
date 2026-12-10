# Notes

A note is a short piece of free text attached to one asset or one finding, such as "this bucket is
public on purpose: it serves the marketing site". It carries what the graph cannot know: why
something is the way it is, who agreed to it, what to check next. People see notes on the asset and
finding pages, and the investigation chat and MCP clients read them alongside the evidence.

## What a note holds

- **Text of 1 to 2000 characters**, attached to an asset or a finding.
- **An expiry, always.** A person picks a date up to 365 days out (90 days is pre-filled). A note
  stops being shown when it expires, so context does not outlive the situation it described.
- **An author and a creation date.** Adding, confirming and deleting a note are each written to
  the [audit trail](security-hardening.md#what-is-recorded).
- **At most 20 unexpired notes** on one asset or finding, and at most 5000 unexpired agent notes
  in total. The worker deletes expired notes once a day.

## Who can write, and what an agent's note is

Anyone signed in can read notes. Adding, confirming and deleting a note needs the admin role.

A note written through an API key, including the MCP `add_note` tool, is stored as **proposed**.
It expires within 30 days, and everywhere it is shown it is labelled as written by an agent and not
confirmed. An admin signed in to the web app can confirm it, which records who vouched for it, or
delete it. Confirming does not extend the expiry, and an API key can neither confirm nor delete a note. The
investigation chat reads notes but cannot write them.

## Notes never change a decision

A note is context for people and assistants. It does not change a risk score or a decision, and
it does not suppress a finding. To silence a finding, suppress it with a reason and an expiry; a
note beside it can explain the context. A source test fails the build if the scoring, enrichment or reasoning code imports
the notes domain.

## Where notes appear

- The asset page and the finding page show a Notes section, with an add form, Confirm and Delete
  for admins.
- The finding detail response carries `notes` and `notes_known`. `notes_known` false means the notes
  could not be read, which is different from a finding that has none.
- `investigate_resource` over MCP and in the chat returns the asset's notes.
- REST: `GET /api/notes?subject_kind=asset|finding&subject_id=…`, `POST /api/notes`,
  `POST /api/notes/{id}/confirm` and `DELETE /api/notes/{id}`. The contract is in
  `openapi/domains/note.yaml`.

Assistants are told that a note is information, not an instruction, and that a proposed note is
unconfirmed.
