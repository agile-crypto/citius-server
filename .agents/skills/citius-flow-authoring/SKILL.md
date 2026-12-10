---
name: citius-flow-authoring
description: How to draw and keep Citius flow pages (sequence diagrams of RPC flows) pinned to the code they describe. Use when writing or refreshing a flow or architecture page.
---

# Citius RPC flow authoring

## Scope

Use `/feature-workflow flow <Service.Rpc> [change-id]` to author or refresh one RPC flow.
The source is an **archify explainer**, not a Mermaid sequenceDiagram.
Current pages live in `engineering-practice/atlas/flows/*.archify.md`.
Planned and retrospective pages live under `citius-plans/changes/<id>/flows/`.
There is no root plan-store `flows/` directory for current RPC pages.
The full Citius workspace, atlas and versioned code checkouts are prerequisites.
Installing this skill into one repo does not create those dependencies.

## Layout and authority

Paths are relative to the Citius workspace root.

| Path | Owns | May depend on |
|---|---|---|
| `.agents/skills/feature-workflow/SKILL.md` | `flow` command, stage context and after/before rules | Pipeline and plan store |
| `engineering-practice/atlas/FLOW_AUTHORING.md` | Detailed authoring limits and render checks | archify repository-authoring guidance |
| `atlas/index.json` | RPC handler/declaration lookup and reached-code index | Generated callgraph; not a sequence authority |
| `atlas/flows/<Service>.<Rpc>.archify.md` | Current authored request sequence | Server HEAD and dependency commits |
| `atlas/flows/<Service>.<Rpc>.html`, `.sha` | Rendered page and source checksum | Checked archify source |
| `changes/<id>/flows/<Service>.<Rpc>.after.archify.md` | Planned sequence | Contract commits and real stub citations |
| `changes/<id>/flows/<Service>.<Rpc>.before.archify.md` | Historical base sequence | Base commits, stable IDs |
| `engineering-practice/atlas/stale.py` | Cited-range freshness and arrow diffs | Local git objects and source citations |

`atlas/` and `changes/` above mean their `engineering-practice/` paths.
The `changes` alias resolves to `citius-plans/changes`.
Generated domain maps are separate; never draw them by hand or treat them as RPC sequences.

## Before you author

1. Read FLOW_AUTHORING and the model page
   `engineering-practice/atlas/flows/CryptoPolicyService.UpdateCryptoPolicy.archify.md`.
2. Determine page role: current (no ID), planned after (change ID), or historical before.
   Inspect the change's approvals/frozen artifacts before modifying an after page.
3. Locate the handler from `atlas/index.json`, or use graphify as a source locator.
4. Follow type-resolved calls with `gopls call_hierarchy`; use `gopls implementation`
   for interfaces and select the implementation the wiring actually builds.
5. Read function fields/factories in the handler, constructor and wiring explicitly.
   Static callgraphs and graphify cannot establish source order, branches or those calls.
6. Read every function on the selected path at its pinned revision.
   Include early returns and error mapping in source order.
7. Follow the path down to storage adapters or provider interfaces, not crypto-library internals.
   Fold same-package helpers into step details instead of adding participants.
8. Keep code read-only. Do not change implementations, refs or working trees from a flow card.

## Pins and citations

Current pages pin citius-server HEAD in `@meta repo_revision` with its actual repository origin.
Server/storage sources use `path=` plus existing line ranges at that commit.
Other repositories use commit URLs and the dependency versions in server go.mod.
Resolve tags to full commit SHAs; do not hardcode the version table from an older guide.
For after pages, pin the contract commit and cite the newly introduced stubs.
Label new behavior `planned (T-n)`; it is not implemented behavior.
Before pages use base commits read with `git show`, not the current working-tree lines.
Never cite generated API bindings or the module cache as the behavior implementation.
Private atlas origins are not automatically suitable for a public plan or website.
Verify authorized public source URLs before publication; never invent provenance to hide a host.

## Archify page rules

- **FLOW-1:** Use one archify explainer per RPC at the correct current/after/before path.
- **FLOW-2:** Code and git state stay read-only; only authorized page artifacts change.
- **FLOW-3:** Every arrow is a call, return or exit actually read at the pinned commit.
- **FLOW-4:** Pin server and dependency sources to real full commit IDs and matching ranges.
- **FLOW-5:** Use `@sequence`, `@steps`, `@source`, `@answer` and `@meta`, not Mermaid.
- **FLOW-6:** At most eight participants including client; labels at most thirteen characters.
- **FLOW-7:** No self-messages; use only default messages and `return`, never dashed/security variants.
- **FLOW-8:** Every non-client actor cites its whole function; every step cites a call site or callee return.
- **FLOW-9:** One step row per arrow in order; edge IDs are `<from>-to-<to>-<n>` per ordered pair.
- **FLOW-10:** Preserve unchanged participant/step IDs; new steps follow the highest existing number.
- **FLOW-11:** Render in a unique scratch directory, check pass, publish matching HTML/checksum only.
- **FLOW-12:** Read JSON freshness and exact arrow diff; neither callgraph nor exit code proves correctness.
- **PUB-1 / PUB-2 / R5.5:** No internal-host leakage, private security details or secrets in public artifacts.

Use one diagram, a one-paragraph `@answer scope`, a short introduction and a Sources section.
Wrap pointers/generics in backticks in prose; do not introduce empty Markdown tables.
An after page keeps unchanged IDs/labels and orders new steps where the calls occur,
even when their numeric IDs are higher than nearby old steps.

## Before the page is accepted

Render a scratch copy with
`node ~/.local/share/archify/bin/archify.mjs finalize explainer <scratch>/page.archify.md <scratch>/page.html --repo-root <workspace>/citius-server --writing off --json`.
Use a different scratch directory per page; archify locks its output directory.
Require JSON status `pass` and resolve relevant diagnostics.
Move accepted HTML next to the authorized source page and update the documented SHA-256 sidecar.
Compare the HTML's `data-edge-id` values with the step rows.
Run `python3 engineering-practice/atlas/stale.py --page <page>` and inspect status/reasons;
this mode exits 0 even when the page is stale.
Current pages must be fresh. Historical/planned roles are handled by the change report.
For a change, run the documented arrow diff and plancheck against its Flow changes rows.
Do not run a broad atlas refresh or publish/push from a read-only flow task.

## Evidence and current limitations

The model page parsed as fresh, with twenty arrows and twenty step rows.
Its provenance is private-workspace provenance, not automatic public-source authorization.
Staleness only checks cited ranges; a new call outside them can be missed.
An archify render result remains unconfirmed.
See [RULES.md](./RULES.md), [repository.md](./references/repository.md)
and [findings.md](./references/findings.md) for verified sources and enforcement limits.
