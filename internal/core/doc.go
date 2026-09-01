// Package core is the shared vocabulary leaf for the cryptographic service.
//
// This package defines value types shared across all domain aggregates:
//   - Operation, WriteOp      - typed enums for crypto and storage operations
//   - KeyCreationSpec          - cross-aggregate DTO for CreateKey
//   - ImportKeySpec            - cross-aggregate DTO for ImportKey
//   - Primitive, Scope          - typed enums for cryptographic primitives and scope variants
//   - ScopeSpec                - (Primitive, Scope) pair for template selection
//   - KeyMaterial              - raw key bytes container
//   - VetForWriter             - pre-write validation interface
//   - NewID(prefix)            - prefixed ULID generator
//
// Import policy:
//   - internal/core/ MUST NOT import any domain package
//     (internal/key/, internal/policy/, internal/service/, etc.).
//   - internal/core/ imports internal/errors (the absolute leaf), generated
//     proto types from gen/go, and the protobuf runtime.
//   - Every domain package imports core as its shared vocabulary.
//
// Generated types are permitted because some domain-layer types have an api-proto-layer
// equivalent type.
//
// The policy is enforced by the core-is-leaf depguard rule in .golangci.yml,
// not by convention.
//
// Application service interfaces (KeyOrchestrator, CryptoOrchestrator) live
// in internal/service/. The Service facade and factory types live in
// internal/app/.
package core
