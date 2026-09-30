# Issue tracker: Local Markdown

Issues and specs live under `.scratch/<effort>/`.

## Implementation conventions

- Specs: `.scratch/<effort>/spec.md`.
- One implementation issue per file: `.scratch/<effort>/issues/NN-<slug>.md`.
- Each issue states its title, status, blocking edges, behavior, and acceptance criteria.
- Comments append under `## Comments`.
- Incoming reports use the triage roles in `triage-labels.md`. Implementation tickets produced from an approved spec are already agent-ready.

## Wayfinding operations

Wayfinding produces decisions before implementation tickets.

- Map: `.scratch/<effort>/map.md`.
- Each decision ticket is a child file under `.scratch/<effort>/issues/NN-<slug>.md`.
- Metadata: `Type: research|prototype|grilling|task`, `Status: open|claimed|resolved`, `Claimed by: <session or none>`, and `Blocked by: <ticket numbers or none>`.
- Select the first numbered open, unclaimed ticket whose blockers are all resolved. Read the map before choosing.
- Claim a ticket by setting its status to `claimed` and identifying the session before working on it. Release unfinished claims back to `open`, preserving progress in `## Comments`.
- Resolve by appending `## Answer` with evidence and asset links, setting status to `resolved`, and adding a named link with a one-line gist to the map's Decisions so far.
- Refer to tickets by descriptive titles, with links, rather than bare numbers.
- Explicitly out-of-scope tickets may use `Status: closed-out-of-scope`; record the reason in the map's Out of scope section.
- Research can be worked independently wherever blockers permit. Resolve grilling and prototype decisions through human feedback; record delegated defaults separately from evidence-backed results.

## Publishing and fetching

Publishing means writing the corresponding local file. Fetch by its path; enumerate child files to query a map's frontier. There is no remote tracker configured.
