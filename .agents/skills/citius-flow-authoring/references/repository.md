# Flow authoring: verified workflow and rules

Source guidance is in the full Citius workspace.
Paths are relative to the workspace root.

## Paths and command roles

| Mode | Source | Pin |
|---|---|---|
| `/feature-workflow flow <Service.Rpc>` | `engineering-practice/atlas/flows/<Service>.<Rpc>.archify.md` | Current citius-server HEAD; dependencies used by the server |
| `/feature-workflow flow <Service.Rpc> <id>` | `citius-plans/changes/<id>/flows/<Service>.<Rpc>.after.archify.md` | Contract commits; new calls cite stubs and say planned |
| Historical/retrospective before | `citius-plans/changes/<id>/flows/<Service>.<Rpc>.before.archify.md` | Historical base commits |

Source files are archify explainers; rendered files are adjacent `.html`.
Current-page checksums are `.sha`, computed from the source Markdown.
Changes are accessed through the engineering-practice/changes symlink.
Current atlas pages are not stored at the root of citius-plans.
Domain maps are generated from graph/domain metadata, not authored as RPC flow pages.
Do not generate a sequence from a static graph: it lacks ordering and fanout resolution.

## Source resolution and disclosure

Use atlas index handler/decl entries, then type-resolved gopls calls/implementations.
Read factories/function fields manually in handler constructors and wiring.
Read every actual function at the cited commit, including early exits and error mapping.
Stop at storage adapters or provider interfaces; do not expand OpenSSL internals into participants.
Current server path citations pin HEAD; dependency URLs pin the versions used by server go.mod.
The source snapshot's server go.mod lists core v0.4.2, provider Go v0.1.0 and ossl-go v0.1.0.
Re-resolve those tags for every new page; older guide tables are not permanent authority.
Public publication requires approved public source provenance and disclosure review.
Private atlas source URLs must not be silently copied into a public plans repo/site.
Do not replace a private host with a guessed public URL that does not contain the commit.

## Archify and checks

One RPC page has a one-paragraph answer scope, meta revision, H1/introduction,
one sequence, one ordered step table and a Sources section.
Actors except client end in source IDs referring to whole functions.
Step details cite caller ranges; returns may cite the callee function.
Use at most eight participants and thirteen-character labels; no self arrows.
Use default messages or return; dashed/security variants are forbidden for legibility.
Every arrow has exactly one matching step row and ordered-pair edge ID.
Preserve IDs/labels for unchanged steps across before/after pages.

Exact documented render command:
`node ~/.local/share/archify/bin/archify.mjs finalize explainer <scratch>/page.archify.md <scratch>/page.html --repo-root <workspace>/citius-server --writing off --json`.
Install the archify renderer before running this command; a render result remains unconfirmed.
Use separate scratch directories because the renderer locks its output directory.
Only a passing render may replace authorized HTML/checksum artifacts.
`grep -o 'data-edge-id="[^"]*"' <page.html>` lists HTML edge IDs for comparison.
`sha256sum <page.archify.md>` computes the documented source digest.
Freshness: `python3 engineering-practice/atlas/stale.py --page <page>`.
This mode returns JSON and exits zero regardless of freshness; inspect status and reasons.
Change report recognizes intentional historical/planned staleness as base/planned.
Arrow diff: `python3 engineering-practice/atlas/stale.py --diff <base> <head>`.
Plan checks compare after/before deltas with Flow changes rows and tasks.
Staleness only checks cited ranges, not unseen additions outside those ranges.
The model page was fresh with 20 messages and 20 steps when parsed.
That is a freshness result, not an independent correctness or rendering proof.

## Full rule catalogue

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| FLOW-1 | Correct current/after/before source paths and command roles. | `.agents/skills/feature-workflow/SKILL.md:95`; `.agents/skills/feature-workflow/SKILL.md:96`; `.agents/skills/feature-workflow/SKILL.md:97` | review |
| FLOW-2 | Read-only code/git state; authorized page artifacts only. | `engineering-practice/atlas/FLOW_AUTHORING.md:13`; `engineering-practice/atlas/FLOW_AUTHORING.md:122` | review |
| FLOW-3 | Read calls/branches and resolve factory wiring; never infer sequence from a graph. | `engineering-practice/atlas/FLOW_AUTHORING.md:37`; `engineering-practice/atlas/FLOW_AUTHORING.md:43`; `engineering-practice/atlas/FLOW_AUTHORING.md:46`; `.agents/skills/feature-workflow/SKILL.md:82` | review |
| FLOW-4 | Correct commit-pinned citations; no generated-code/cache behavior citations. | `engineering-practice/atlas/FLOW_AUTHORING.md:18`; `engineering-practice/atlas/FLOW_AUTHORING.md:32` | lint (partial) / review |
| FLOW-5 | Archify explainer syntax, not Mermaid. | `engineering-practice/atlas/FLOW_AUTHORING.md:58`; `engineering-practice/atlas/flows/CryptoPolicyService.UpdateCryptoPolicy.archify.md:10` | lint (archify) |
| FLOW-6 | Participant count, labels and actor IDs obey compact limits. | `engineering-practice/atlas/FLOW_AUTHORING.md:90` | lint (archify) |
| FLOW-7 | No self-messages; only default/return variants. | `engineering-practice/atlas/FLOW_AUTHORING.md:92`; `engineering-practice/atlas/FLOW_AUTHORING.md:93` | lint (partial) / review |
| FLOW-8 | Whole-function actor sources and call-site/return step sources. | `engineering-practice/atlas/FLOW_AUTHORING.md:97`; `engineering-practice/atlas/FLOW_AUTHORING.md:101` | lint (partial) / review |
| FLOW-9 | One ordered step row per arrow and per-pair edge IDs. | `engineering-practice/atlas/FLOW_AUTHORING.md:98` | lint (archify) / review |
| FLOW-10 | Stable IDs; contract-stub after pages and historical before pages. | `.agents/skills/feature-workflow/SKILL.md:96`; `.agents/skills/feature-workflow/SKILL.md:97` | review; plancheck |
| FLOW-11 | Unique scratch render, pass, matching HTML/checksum. | `engineering-practice/atlas/FLOW_AUTHORING.md:107`; `engineering-practice/atlas/FLOW_AUTHORING.md:122` | lint (archify) / review |
| FLOW-12 | Read freshness JSON and arrow diff; no exit-only acceptance. | `engineering-practice/atlas/stale.py:13`; `engineering-practice/atlas/stale.py:295`; `engineering-practice/plan/plancheck.py:151` | lint (partial) / review |
| R5.5 | Never publish key/credential material. | `citius-plans/GOLDEN_RULES.md:70` | review |
| PUB-1 | Public pages must have public-safe verified provenance and no internal hosts/paths. | `citius-plans/roadmap/GITHUB_ROADMAP_HANDOFF.md:14`; `engineering-practice/atlas/FLOW_AUTHORING.md:18`; disclosure requirement | review |
| PUB-2 | Unreleased security details stay private. | `agile-crypto.github.io/tools/build_pages.py:493` | review |

The authoring limits come from the current guide. Only its documented renderer/checker
enforcement is labelled lint; source-order and security claims still require review.