# Citius RPC flow rules

Evidence: `.agents/skills/citius-flow-authoring/references/`.
Source of truth: `citius-plans/flows/README.md`; tools in `citius-plans/tools/flows/`.
`render.sh (archify)` means archify fails the render when the rule is broken; it runs only when someone runs `tools/flows/render.sh`, not in CI.

| ID | Rule | Enforced |
|---|---|---|
| FLOW-1 | Current sources live in citius-plans/flows/; change after/before sources live in citius-plans/changes/<id>/flows/. | review |
| FLOW-2 | Keep implementation and git state read-only; only authorized page/render/checksum artifacts may change. | review |
| FLOW-3 | Read every selected function and branch; callgraphs locate code but do not prove sequence or factory behavior. | review |
| FLOW-4 | Pin actual server/dependency commits and matching source ranges; never cite generated code or the module cache as behavior. | render.sh (archify, partial) / review |
| FLOW-5 | Author an archify explainer with @sequence/@steps/@source/@answer/@meta, not Mermaid. | render.sh (archify) |
| FLOW-6 | At most 8 participants including client, labels at most 13 characters, valid actor IDs. | render.sh (archify) |
| FLOW-7 | No self-messages; use default and return only, never dashed/security message variants. | render.sh (archify, partial) / review |
| FLOW-8 | Non-client actors cite whole functions; every step cites its call site or callee for a return. | render.sh (archify, partial) / review |
| FLOW-9 | One step per arrow, in order; edge IDs count each ordered participant pair from 1. | render.sh (archify) / review |
| FLOW-10 | Keep unchanged IDs/labels; number new steps after the highest old one; after pages cite contract stubs and say planned. | review |
| FLOW-11 | Render in unique scratch directories (render.sh does); accept pass status, match HTML edge IDs and keep .html/.sha/.receipt.json uncommitted. | render.sh (archify) / review; gitignore |
| FLOW-12 | Inspect freshness JSON and exact arrow delta; --page exit 0 is not proof of fresh code. | stale.py (partial) / review |
| R5.5 | Never include key bytes, PINs or credentials in pages, renders or attachments. | review |
| PUB-1 | citius-plans is private: review page text, findings and local paths before any public copy; verify public provenance rather than inventing URLs. | review |
| PUB-2 | Unreleased security findings go to private reporting, not public pages or PRs. | review |