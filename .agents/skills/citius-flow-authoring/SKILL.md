---
name: citius-flow-authoring
description: "Use when drawing, refreshing or checking a Citius RPC flow page, an archify sequence diagram in citius-plans/flows/ or a change's after/before page whose every arrow is pinned to the code it describes."
---

# Citius RPC flow authoring

## Scope

One page per RPC: what one request does, from the gRPC handler down to storage or the provider port.
The source is an **archify explainer**, not a Mermaid sequenceDiagram.
Current pages live in the private plans repo: `citius-plans/flows/<Service>.<Rpc>.archify.md`.
Planned and retrospective pages live in `citius-plans/changes/<id>/flows/`.
`citius-plans/flows/README.md` is the authoring guide; where this summary and it differ, it wins.
The factory Builder agent draws and refreshes pages and opens docs-only pull requests on citius-plans;
the nightly refresh asks it to redraw the pages `stale.py` reports (`citius-plans/flows/README.md`).
The tools read sibling checkouts: the folder holding citius-plans also holds citius-server, citius-core, ...
(`CITIUS_ROOT` overrides it; a worktree under `.worktrees/` resolves to its main checkout).

## Layout and authority

Paths are relative to the folder that holds citius-plans and its sibling code checkouts.

| Path | Owns | May depend on |
|---|---|---|
| `citius-plans/flows/README.md` | Rules, page format, archify limits and checks | archify explainer syntax |
| `citius-plans/flows/<Service>.<Rpc>.archify.md` | Current request sequence, one page per RPC | citius-server HEAD and the dependency commits its go.mod uses |
| `citius-plans/flows/<Service>.<Rpc>.html`, `.sha`, `.receipt.json` | Render, source checksum, failed-render receipt (gitignored) | A checked archify source |
| `citius-plans/changes/<id>/flows/<Service>.<Rpc>.after.archify.md` | Planned sequence | Contract commit and real stub citations |
| `citius-plans/changes/<id>/flows/<Service>.<Rpc>.before.archify.md` | Historical base sequence | Base commits, stable IDs |
| `citius-plans/changes/<id>/impact.json` (`flows`) | RPCs whose handler reaches changed code | Impact analyzer call graph; not a sequence authority |
| `citius-plans/tools/flows/stale.py` | Cited-range freshness, reached RPCs, arrow diffs | Local git objects of the sibling checkouts |
| `citius-plans/tools/flows/render.sh` | Render and check every changed page | node, archify and a citius-server checkout |
| `citius-server/internal/grpc/<service>/` | The handler method a page starts from | Wiring in `internal/cmd/server/wire.go` |

There is no generated RPC index, domain page or call-graph refresh any more; do not look for one.
Never draw a sequence from a static graph: it loses order, branches and function-field calls.

## Before you author

1. Read `citius-plans/flows/README.md` fully, then the model page
   `citius-plans/flows/CryptoPolicyService.UpdateCryptoPolicy.archify.md`.
2. Determine page role: current, planned after (change ID), or historical before.
   Inspect the change's approvals/frozen artifacts before modifying an after page.
3. Find the handler: the method named like the RPC on the service's handler in
   `citius-server/internal/grpc/<service>/` (`graphify query` in citius-server locates it).
   For a change, draw the RPCs it reaches: `python3 citius-plans/tools/flows/stale.py --change <id>`.
4. Follow type-resolved calls with `gopls call_hierarchy`; use `gopls implementation`
   for interfaces and select the implementation the wiring actually builds.
5. Read function fields/factories in the handler, constructor and wiring explicitly.
   gopls and graphify cannot establish source order, branches or those calls.
6. Read every function on the selected path at its pinned revision.
   Include early returns and error mapping in source order.
7. Follow the path down to storage adapters or provider interfaces, not crypto-library internals.
   Fold same-package helpers into step details instead of adding participants.
8. Keep code read-only. Do not change implementations, refs or working trees while drawing.

## Pins and citations

Current pages pin citius-server HEAD:
`@meta repo_url="https://github.com/agile-crypto/citius-server.git" repo_revision=<40-hex sha>`.
Server/storage sources use `path=` plus line ranges that exist at that commit.
Other repositories use `https://github.com/agile-crypto/<repo>/blob/<sha>/<path>#La-Lb` URLs
at the versions server go.mod uses; resolve tags to full SHAs rather than trusting the guide's table.
For after pages, pin the contract commit and cite the newly introduced stubs.
Label new behavior `planned (T-n)`; it is not implemented behavior.
Before pages use base commits read with `git show`, not the current working-tree lines.
Never cite generated API bindings (`citius-api-go/gen`) or the module cache.
citius-plans is private. Copying a page or render anywhere public still needs a PUB-1 review:
the source URLs are public GitHub, but step text, findings and local paths may not be.

## Archify page rules

- **FLOW-1:** One archify explainer per RPC: current in `citius-plans/flows/`, after/before in `changes/<id>/flows/`.
- **FLOW-2:** Code and git state stay read-only; only authorized page artifacts change.
- **FLOW-3:** Every arrow is a call, return or exit actually read at the pinned commit.
- **FLOW-4:** Pin server and dependency sources to real full commit IDs and matching ranges.
- **FLOW-5:** Use `@sequence`, `@steps`, `@source`, `@answer` and `@meta`, not Mermaid.
- **FLOW-6:** At most eight participants including client; labels at most thirteen characters.
- **FLOW-7:** No self-messages; use only default messages and `return`, never dashed/security variants.
- **FLOW-8:** Every non-client actor cites its whole function; every step cites a call site or callee return.
- **FLOW-9:** One step row per arrow in order; edge IDs are `<from>-to-<to>-<n>` per ordered pair.
- **FLOW-10:** Preserve unchanged participant/step IDs; new steps follow the highest existing number.
- **FLOW-11:** Render in a unique scratch directory, check pass, keep matching HTML/checksum uncommitted.
- **FLOW-12:** Read JSON freshness and exact arrow diff; neither a call graph nor an exit code proves correctness.
- **PUB-1 / PUB-2 / R5.5:** No internal-host leakage, private security details or secrets in public artifacts.

Use one diagram, a one-paragraph `@answer scope`, a short introduction and a Sources section.
Wrap pointers/generics in backticks in prose; do not introduce empty Markdown tables.
An after page keeps unchanged IDs/labels and orders new steps where the calls occur,
even when their numeric IDs are higher than nearby old steps.

## Before the page is accepted

Render with `citius-plans/tools/flows/render.sh <page>` (or `changes/<id>` for a change's pages).
It renders each page whose `.sha` is out of date in its own scratch directory with
`finalize explainer --repo-root <citius-server>`, fails on broken limits or citations and leaves `<page>.receipt.json`.
The guide's manual scratch command does the same for one page; never render into `flows/` directly.
Compare the HTML's `data-edge-id` values with the step rows.
Run `python3 citius-plans/tools/flows/stale.py --page <page>` and inspect status/reasons;
this mode exits 0 even when the page is stale. Current pages must be fresh.
For a change, `stale.py --change <id>` reports before pages as `base` and after pages as `planned`;
then run `stale.py --diff <base> <head>` and compare the delta with the Flow changes rows
(the plan checker does this where it is available).
Never commit `.html`, `.sha` or `.receipt.json`; `.gitignore` covers `.html`/`.sha` only under `flows/`,
so check `git status` for change-local renders. Pages reach citius-plans only by a docs-only
pull request; never push from a read-only task.

## Evidence and current limitations

Current pages pin the public citius-server URL; some change-local pages still pin an internal host.
Staleness only checks cited ranges; a new call outside them can be missed.
See [RULES.md](./RULES.md), [repository.md](./references/repository.md)
and [findings.md](./references/findings.md) for verified sources and enforcement limits.
