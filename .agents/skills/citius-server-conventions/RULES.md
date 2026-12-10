# Citius server hard rules

Read `.agents/skills/citius-server-conventions/SKILL.md` before changing, reviewing or planning this repository. Evidence and exceptions are in `.agents/skills/citius-server-conventions/references/rules.md` and `references/checks.md` under that installed skill directory.
`lint` and `hook` below describe the reviewed working-tree configuration; some guardrails are uncommitted. `review` means no automatic guarantee. Tests/main and the interactive-login program have documented lint exceptions.

| ID | Rule | Enforced |
|---|---|---|
| R1.1 | Consumers import lower layers; core must not import server, Vault, OpenSSL or auth adapters. | review here; core lint separately |
| R1.4 | Core `service/` owns use cases; server `internal/app` owns cross-context startup checks. | review |
| R1.5 | Handlers use per-request factories and narrow core ports, not repositories, storage or concrete providers. Never cache factory results across requests. | lint imports; review lifetime |
| R1.6 | Use core `FromProto`/`ToProto`; do not add server-owned domain conversion rules. | review |
| R1.9 | New remote ports need serializable explicit parameters, safe zero values, context first, error last and bounded lists; no functional options across transport. | review |
| R1.10 | Do not stage `gen/` or `graphify-out/`; regenerate bindings from their authoritative sources. | review |
| R2.1 | Return core domain errors from service/handler boundaries; no `fmt.Errorf` in server library code. | lint |
| R2.2 | Declare an operation name and use core `errors.New`/`Wrap`; inspect codes with `IsXxx`/`As`, not strings. | review; errorlint partial |
| R2.4 | Use `internal/grpc/status.ToStatusError` for domain errors; construct gRPC statuses only in that mapping package. | lint; test |
| R2.5 | Send only the outermost domain message. Never expose inner causes or operation names. | test; review |
| R2.6 | Log unexpected non-domain errors and return `Internal` with `internal error`. | test; review |
| R2.8 | No panic, process exit or fatal/panic logging in library code. | lint with documented exclusions |
| R3.1 | Authorize named resources, reject unsupported fields, convert with core, then invoke the use case. | review |
| R3.2 | Reject fields that nothing consumes; never silently accept unsupported intent or scheduling. | test; review |
| R3.4 | Reject nil factories and authorization checks; disabled auth requires an explicit allow closure. | test; review |
| R3.5 | Validate advertised provider capabilities against the template catalogue at startup. | test; review |
| R4.1 | Keep testify test-only; use table cases and `t.Run` for behavior variants. | lint imports; review style |
| R4.3 | Test real wiring and real providers; cover every backend's successful `ProviderOutput` contract. | test; review coverage |
| R4.4 | Prove each new check with a failing negative control and restore the original bytes. | review |
| R4.5 | Do not weaken assertions or edit conformance cases to obtain green. Trace and explain changed expectations. | hook warnings; review |
| R4.6 | Crypto changes require independent vectors or cross-provider verification, not only self round-trips. | test; review |
| R5.1 | Keep private provider payloads out of northbound metadata and clone shared catalogue responses. | test; review |
| R5.4 | Enforce injected per-resource checks as well as network method permissions; missing claims deny when auth is enabled. | test; review |
| R5.5 | Never log key bytes, PINs, bearer tokens or introspection credentials. | review |
| R6.1 | Comments explain behavior and reasons, not plan/ticket/finding IDs or implementation phases. | hook/diff lint partial |
| R6.2 | Request context comes first; use construction-local options, not transport options. | review |
| R6.3 | Assert generated server/port interfaces and document request/response mappings. | compile/test; review |
| R6.4 | Use structured `log/slog`; no `fmt.Print*` in library code. | lint printing; review logging |
| R6.5 | Use lowercase import aliases, snake_case Go filenames and documented exports. | lint |
| R6.6 | Run the CI gate, stage explicit paths, never bypass hooks or amend, and push only when asked. | pre-push hook; review |
| SRV-1 | Northbound source is `api/proto`; provider source is `proto/server/provider`; canonical store is in `citius-core`, not the server duplicates. | review |
| SRV-2 | Do not claim encrypted or durable storage from `logical.InmemStorage`, protobuf tags or Vault SDK imports. | review |
| SRV-3 | Coordinate compound writes across request factories and test conflicts/partial failures; do not claim transactions or CAS without implementation. | review |
| SRV-4 | FIPS activation is not certification evidence. Do not fabricate validated-module properties. | review |
| SRV-5 | Validate provider protobuf requests before dispatch and reuse the compiled validator. | test; review |
| SRV-7 | Public `embed` exports stable value/API types and direct handlers, never `internal` implementation types. | compile/test; review |
| SRV-8 | Check every shipping build tag explicitly; default CI does not validate `vault_plugin`. | extra lint; review |