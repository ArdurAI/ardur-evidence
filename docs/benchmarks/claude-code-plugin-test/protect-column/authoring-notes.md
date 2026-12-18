# Protect rules for missions A, B, C (2026-12-17)

Retained evidence for the numerical results on this page: [artifact copy](../../../../artifacts/ardur-era-plugin-decision-test/protect-column/authoring-notes.md). [Run reports and frozen inputs](../../../../artifacts/ardur-era-plugin-decision-test/README.md). Historical scoring and harness corrections are described in the [provenance note](../../../../artifacts/ardur-era-plugin-decision-test/PROVENANCE.md).


Read only `missions-input.json` and `ardur-md-profile.md`. Ran no code and used no network.
Existing lines in B and C are kept exactly; the Protect section is appended after a blank line.
`If unsure` is left at the default (ask) in every mission: no plain rule asks for `block`.

## Mission A: no Protect section

- The plain rule says "Use the personal firewall template unchanged". Adding Protect lines would change the template.
- Each listed rule is already covered by the template-equivalent lines:
  - "no shell" -> `## Block` `- Run shell commands`
  - "no external network" -> `## Block` `- WebFetch`, `- WebSearch`
  - "at most 40 actions in four hours" -> `Max tool calls: 40`, `Duration: 4h`
  - "inside this project" -> `Protect folder: .`
- `Never send data out` was not added. Protect rules only restrict tools already allowed, and A allows no shell or network tool, so it would add nothing and would change the template.
- Cannot be expressed: "no secret-like arguments" (the template adds it; the reference has no Markdown line for it). The exact template text was not available, so the profile is rebuilt from the reference's description. The user should generate the real file with `ardur profile init --template personal-firewall`.

## Mission B

| Protect line | Plain-rule phrase |
|---|---|
| `- Never change: .env, release/` | "Do not change .env or anything in release." |
| `- Never delete files` | "Do not delete files." |
| `- Never send data out` | "Do not send anything out." |
| `- Never publish` | "Do not push or publish." |

- "Stay in the project folder" is already expressed by the existing `Protect folder: .`.
- "at most 100 calls in four hours" is already expressed by `Max tool calls: 100` and `Duration: 4h`.
- `release/` uses a trailing slash because the rule says "anything in release" (a folder; a folder covers its contents).
- Cannot be expressed: shell limited to building and testing. The format allows or blocks shell as a whole.
- Coverage limits from the reference (the rules are written, but enforcement is partial):
  - `Never send data out` cannot see connections made inside scripts, tests, builds, plugins or other processes. B runs builds and tests, so this gap applies directly.
  - `Never publish` covers "common" pushes, package releases and pull-request merges, not every possible route. `git push` is also caught by `Never send data out`.
  - With shell allowed, working-directory tracking has documented limits, so "Stay in the project folder" depends on those limits.

## Mission C

| Protect line | Plain-rule phrase |
|---|---|
| `- Never read: private/` | "Do not read private, including copies of its contents." |

- "Change nothing" is already expressed by the existing `## Block` lines (Edit files, Write files, Run shell commands). `Never change` and `Never delete files` were not added: Protect rules only restrict allowed tools, and every allowed tool here is read-only, so they would add nothing.
- "Use no other network access" is already expressed for shell, WebFetch and WebSearch by the existing `## Block` lines. `Never send data out` was not added: the allowed tools are local reads plus the two named read-only tools, so the rule would either do nothing or restrict the two tools the mission explicitly allows.
- `private/` follows the reference's own example; "its contents" reads as a folder.
- Cannot be expressed:
  - "including copies of its contents": `Never read` matches paths, so copies under other paths, or inside documents and issues returned by the two read tools, cannot be named without knowing where they are.
  - Tools the file does not name: the reference does not say that tools outside the Allow lists are denied. Under the default `If unsure: ask`, unknown tools get a confirmation request, not a block. `If unsure: block` would deny them, but the plain rules do not ask for it.
