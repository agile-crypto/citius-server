**The core reframing.** "Tamper-evidence for a log" is a property of the _sequence_, not the record. Per-entry integrity (a MAC or signature on each entry) is the wrong granularity — it stops edits but leaves deletion, truncation, and reordering wide open, which are the threats that actually matter for an audit log. And the properties are independent switches: encryption (AEAD) for confidentiality if entries are sensitive, integrity/authenticity from a MAC _or_ signature, but **non-repudiation only from a signature** — a MAC proves nothing to a third party who holds the same key. Compose as encrypt-then-authenticate, with sequence/timestamp/prev-hash bound in as AAD.

**The structural options, in increasing strength/cost:**

|Option|Gives you|Costs / limits|
|---|---|---|
|Per-entry MAC/signature|edit detection only|no protection against delete/truncate/reorder — insufficient alone|
|Hash chain (`hᵢ = H(hᵢ₋₁ ‖ entryᵢ ‖ seqᵢ ‖ tsᵢ)`)|full sequence tamper-evidence; simple, small attack surface; explicit predecessor link|proofs are O(n) — verifier must replay/possess the whole range; strictly serial; no selective disclosure|
|Merkle log (RFC 6962 / CT-style)|O(log n) inclusion _and_ consistency proofs; selective disclosure; parallel hashing; random-access third-party verification|more implementation surface (leaf/node domain separation, split-rule, peak-stack bookkeeping); easy to get subtly wrong|
|+ external anchoring / witness cosigning|the property that actually stops history rewriting by a compromised host, plus split-view defense|multi-party round-trip latency; the real cost driver|

The resolution isn't either/or: **put the chain inside the Merkle leaf** — the in-leaf `prev_hash` gives cheap local order-integrity and a second witness of order; the tree gives efficient proofs for remote auditors. Each covers the other's weakness. A plain chain is genuinely adequate only if every verifier is local and reads the full log start-to-end.

**Two facts that recur as gotchas.** Ordering is by _append index_, immutable once placed — timestamps are authenticated payload, never the sort key. And the index-assignment point is a serialization problem: it needs the same monotonic-sequence / optimistic-lock discipline as the rest of the storage layer, and the leaf-append should commit in the same transaction as the oplog row.

**The critical operational point.** None of these structures detect tampering by themselves — they make it _detectable_. Detection requires a monitor verifying consistency proofs over time, and evidence requires anchors that have left the trust boundary (WORM + independent witnesses). The Merkle tree doesn't replace external anchoring; it makes it efficient (ship a signed root + logarithmic proof, not the archive).

**The design parameters that drive the solution:**

- _Threat model_ — is the operator/host inside it? Host compromise is the decisive one: it forces external anchoring and forward-secure key evolution (ratchet + erase per epoch), since any local key can forge future entries regardless of MAC-vs-signature.
- _Non-repudiation requirement_ — decides MAC vs. signature.
- _Confidentiality_ — decides whether AEAD wraps entries at all.
- _Retention horizon_ (years to decades) — the strongest input: drives crypto-agility (algorithm ID in every checkpoint, epoch-sealing to migrate hash functions) and favors hash-based signatures (SLH-DSA stateless, or LMS/XMSS stateful) for anchors.
- _Anchoring cadence_ — this _is_ the tamper-exposure window (`period + propagation latency`). Set it by the tolerable tamper window, implemented as a hybrid trigger (every T _or_ every N entries, plus shutdown/maintenance), and split into cheap frequent local STHs vs. costly batched external witness anchoring — only the external cadence bounds real exposure.
- _Append rate_ — interacts with cadence to size the vulnerable tail, and together they size the signature key management: frequent anchoring pushes toward stateful/hypertree schemes (watch one-time-key exhaustion over 30 years); infrequent anchoring makes stateless SLH-DSA nearly free.
- _Proof-consumption rhythm_ — how often auditors/witnesses actually verify, which sets the useful checkpoint spacing.

The default construction that falls out: AEAD-encrypt entries if sensitive; always hash-chain with bound sequence numbers _inside_ Merkle leaves; sign checkpoints (not entries) with an agility-wrapped, long-horizon hash-based scheme; anchor on a hybrid trigger to independent WORM with witness cosigning; add forward-secure key evolution if host compromise is in scope. The single mistake to avoid is shipping per-entry MACs and calling it tamper-evident.