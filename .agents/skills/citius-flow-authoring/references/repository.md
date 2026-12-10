# Flow authoring: verified workflow and rules

Source guidance is `citius-plans/flows/README.md` in the private plans repo.
Paths are relative to the folder that holds citius-plans and its sibling code checkouts.

## Paths and page roles

| Role | Source | Pin |
|---|---|---|
| Current page | `citius-plans/flows/<Service>.<Rpc>.archify.md` | Current citius-server HEAD; dependencies used by the server |
| Planned after page | `citius-plans/changes/<id>/flows/<Service>.<Rpc>.after.archify.md` | Contract commits; new calls cite stubs and say planned |
| Historical/retrospective before | `citius-plans/changes/<id>/flows/<Service>.<Rpc>.before.archify.md` | Historical base commits |

Source files are archify explainers; rendered files are adjacent `.html`.
Checksums are `.sha`, computed from the source Markdown; a failed render leaves `.receipt.json`.
All three are gitignored in `citius-plans/flows/` and are not committed.
The Builder agent draws and refreshes pages from read-only checkouts and opens docs-only pull requests;
the nightly `cartographer-nightly` job asks it to redraw what `stale.py` reports stale.
The former engineering-practice atlas (index, domain pages, call graph, refresh) is deleted.
Do not generate a sequence from a static graph: it lacks ordering and fanout resolution.

## Source resolution and disclosure

Find the handler method on the service's handler in `citius-server/internal/grpc/<service>/`
(`graphify query` in citius-server), then follow type-resolved gopls calls/implementations.
A change's reached RPCs come from `changes/<id>/impact.json` `flows`, read by `stale.py --change <id>`.
Read factories/function fields manually in handler constructors and wiring.
Read every actual function at the cited commit, including early exits and error mapping.
Stop at storage adapters or provider interfaces; do not expand OpenSSL internals into participants.
Current server path citations pin HEAD; dependency URLs pin the versions used by server go.mod.
The guide's table lists core v0.4.2, provider Go v0.1.0 and ossl-go v0.1.0 with full SHAs.
Re-resolve those tags for every new page; the table is a snapshot, not permanent authority.
Current pages use the public `https://github.com/agile-crypto/citius-server.git` repo_url.
The pages themselves live in a private repo: public copies still need a disclosure review.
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

Batch render and check: `citius-plans/tools/flows/render.sh` (all of `flows/`),
`render.sh changes/<id>` (also that change's pages) or `render.sh <page> ...`.
It skips pages whose `.sha` matches, renders each page in its own scratch directory with
`finalize explainer --json --writing off --repo-root <root>/citius-server`, and on failure
writes `<page>.receipt.json` and exits non-zero. It needs node, archify (`ARCHIFY` overrides) and a server checkout.
Manual one-page command (the guide's Check section):
`node ~/.local/share/archify/bin/archify.mjs finalize explainer <scratch>/page.archify.md <scratch>/page.html --repo-root <root>/citius-server --writing off --json`.
Use separate scratch directories because the renderer locks its output directory.
Only a passing render may replace the local HTML/checksum artifacts.
`grep -o 'data-edge-id="[^"]*"' <page.html>` lists HTML edge IDs for comparison.
`sha256sum <page.archify.md>` computes the documented source digest.
Freshness: `python3 citius-plans/tools/flows/stale.py --page <page>`.
This mode returns JSON and exits zero regardless of freshness; inspect status and reasons.
The report (no args, or `--change <id>`) exits 1 when a page is stale or a reached RPC has no page;
it reports intentional historical/planned staleness as base/planned.
Arrow diff: `python3 citius-plans/tools/flows/stale.py --diff <base> <head>`.
Plan checks (`engineering-practice/plan/plancheck.py`, which imports this stale.py) compare
after/before deltas with Flow changes rows and tasks.
Staleness only checks cited ranges, not unseen additions outside those ranges.
The model page parsed fresh with 20 messages and 20 steps at its new path.
That is a freshness result, not an independent correctness or rendering proof.

## Full rule catalogue

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| FLOW-1 | Correct current/after/before source paths and page roles. | `citius-plans/README.md:34`; `citius-plans/flows/README.md:13`; `citius-plans/PLAN_FORMAT.md:69` | review |
| FLOW-2 | Read-only code/git state; authorized page artifacts only. | `citius-plans/flows/README.md:26`; `citius-plans/flows/README.md:121` | review |
| FLOW-3 | Read calls/branches and resolve factory wiring; never infer sequence from a graph. | `citius-plans/flows/README.md:5`; `citius-plans/flows/README.md:50`; `citius-plans/flows/README.md:58`; `citius-plans/flows/README.md:62` | review |
| FLOW-4 | Correct commit-pinned citations; no generated-code/cache behavior citations. | `citius-plans/flows/README.md:31`; `citius-plans/flows/README.md:32`; `citius-plans/flows/README.md:46` | lint (partial) / review |
| FLOW-5 | Archify explainer syntax, not Mermaid. | `citius-plans/flows/README.md:72`; `citius-plans/flows/CryptoPolicyService.UpdateCryptoPolicy.archify.md:10` | lint (archify) |
| FLOW-6 | Participant count, labels and actor IDs obey compact limits. | `citius-plans/flows/README.md:104` | lint (archify) |
| FLOW-7 | No self-messages; only default/return variants. | `citius-plans/flows/README.md:106`; `citius-plans/flows/README.md:107` | lint (partial) / review |
| FLOW-8 | Whole-function actor sources and call-site/return step sources. | `citius-plans/flows/README.md:111`; `citius-plans/flows/README.md:115` | lint (partial) / review |
| FLOW-9 | One ordered step row per arrow and per-pair edge IDs. | `citius-plans/flows/README.md:112` | lint (archify) / review |
| FLOW-10 | Stable IDs; contract-stub after pages and historical before pages. | `citius-plans/PLAN_FORMAT.md:18`; `citius-plans/PLAN_FORMAT.md:73`; `citius-plans/tools/flows/stale.py:26` | review; plancheck |
| FLOW-11 | Unique scratch render, pass, matching HTML/checksum, not committed. | `citius-plans/flows/README.md:121`; `citius-plans/flows/README.md:137`; `citius-plans/tools/flows/render.sh:4`; `citius-plans/tools/flows/render.sh:48`; `citius-plans/.gitignore:3` | lint (archify) / review; gitignore |
| FLOW-12 | Read freshness JSON and arrow diff; no exit-only acceptance. | `citius-plans/tools/flows/stale.py:12`; `citius-plans/tools/flows/stale.py:334`; `engineering-practice/plan/plancheck.py:151` | lint (partial) / review |
| R5.5 | Never publish key/credential material. | `citius-plans/GOLDEN_RULES.md:70` | review |
| PUB-1 | Public copies need public-safe verified provenance and no internal hosts/paths. | `citius-plans/README.md:11`; `citius-plans/roadmap/GITHUB_ROADMAP_HANDOFF.md:14`; `citius-plans/flows/README.md:32` | review |
| PUB-2 | Unreleased security details stay private. | `agile-crypto.github.io/tools/build_pages.py:493` | review |

The authoring limits come from the current guide. Only its documented renderer/checker
enforcement is labelled lint; source-order and security claims still require review.