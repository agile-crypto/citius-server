Work in progress.


- `TESTCASES.md` define set of desirable test cases. Claude-generated plan for task available in  design docs available in `IMPLEMENTATION_PLAN.md`.
- Supported options and kind of errors that may be returned are specified in [`interfaces.go`](./interfaces.go)


### Oplogs discussion

- Oplogs uniquely identify and serialize database mutations. The state of the DB can be recovered from a previous state and the list of oplogs between the two states.
- Oplogs are used for state replication. If a mutation needs not be replicated, then it doesnt need an associated oplog entry. 
- Oplogs contains the following information:
    - Resource/entity of concern (--> know which DB table is updated + how to parse the proto-serialized value)
    - Operation type: Create, Update, Delete
    - Metadata: metadata associated with the resource
        - metadata in Boundary includes: "resource-public-id", "resource-type", "op-type", "scope-id"(OAuth scope)
    - Proto-serialized value of the resource (see boundary -> read_wrtier.go, l96->149 == an oplog Message embeds a proto.Message, which is the "value of the resource")
- Boundary allows multiple mutations per ticket (ie. per oplog) as long as they affect the same resource type. It doesnt work in our settings: when a key is created, both a `Key` and a `KeyVersion` are persisted in storage, atomically. For correctness, both operations should correspond to a single ticket or oplog. Alternatives:
    - One ticket per persisting operation (ie. creating two `Key` objects yield 2 oplogs, even if atomic at the application). Requires: getting/redeeming tickets in batch (redeem fails if the first ticekt is already redeemed). **Pros**: Simple oplog formatting (one oplog per operation). DB queries can get all modifications targeting a given type or a given operation. State replication can be parallelized per resource type / table name (one process per resource type mutations). In other words, oplogs may be sharded. **Cons**: Many tickets per transaction, waste of space in DB for operations having similarities (eg. same type name, ops grouped in array, etc.), waste of compute (repeating one transaction requires fetching N tickets). Cannot identify which mutations were part of the same transaction (ie. not possible to isolate atomic operations).
    - Oplogs may contain different operations on different resource types. `Data` is an array of (optype, typeName, typeValue) tuples. **Pros**: Lightweight. Contains whole application transactions (can draw boundaries between atomic operations). **Cons**: Cannot filter oplogs based on resource type. 
    - **Note**: Both options are functionally similar. They serialize the DB mutations uniquely and in order. 
    - **Additional note about boundary**: in Boundary, there is one ticketing system per aggregate type but the construction allows any "domain name" for a group of tickets (see line 50 of ticketer.go).
    - **Choice/Mitigation**: The only scenario (for now) involving mutations of different resources is for `Key` and `KeyVersion`, both from the same repository in the same package. We may group oplogs per package instead of per resource. In that case, the ticket/oplog group for `Key` and `KeyVersion` related oplogs may be `key`. 
- Summary: tickets can be sharded by domain. In our application, a domain is usually a package name. Ops: `GetTicket(ctx, domainName)`.
    - `OplogEntry` and `Metadata` defined in [store/oplog.proto](../../proto/store/oplog.proto)
    - `Operation` and `OpType` defined in [oplog.proto](../../proto/messages/oplog.proto)
    - Oplogs are protected by a MAC computed over the field `operations`.


## Design and architecture

### Oplogs

**Oplogs** serve as audit logs for storage mutations. They define a unique ordering for create, update, and delete operations, whose purpose is to verify storage state (audit + observability) and to enable replication (for DB replicas). To each **transaction** (ie. atomic set of operations mutating the DB) corresponds a single oplog entry that describes the atomic operations in order. 

An oplog entry belongs to a `domain` that can be anything. Initially, we envision one domain per package (eg. `key`, `provider`, etc.) as transactions are expected to be within the boundaries of a package. Having such domains enable **sharding** (either for availability or replication, as each shard can be reconstructed independently from others). An oplog entry also has a `version` that must be unique within its `domain` and defines the ordering between oplogs of the same domain. A GORM unique index is set over the tuple (domain, version) to enforce the uniqueness of a version within a domain. Additionally, there should be no version gap (ie. if there exists some entry with version *v > 0* within domain *d*, then there exists some entry with version *v-1* within domain *d*). Such property must be enforced by the application layer. 

An oplog entry contains a protobuf-encoded list of **operations**, describing the storage mutation as a triplet (type_name, op_type, value), where `type_name` identifies the resource, `op_type` the operation (create, update, or delete), and `value` the value associated with the operation. `Operation` and `OpType` are defined in [oplog.proto](../../proto/messages/oplog.proto). 

An oplog entry is protected by a MAC for integrity and authentication. The MAC is computed over the fields `(Version, Domain, Operations, MacKeyID, Metadata)`. Metadata (key/value pairs) may be associated with an oplog entry Storage-layer values for `OplogEntry` and `Metadata` are defined in [store/oplog.proto](../../proto/store/oplog.proto).

#### Usage

To every transaction mutating the storage must correspond a single oplog entry. In practice, the oplog entry is written right after the transaction completed. We should use a ticketting mechanism similar to *Boundary* for *optimistic locking*, so that we can achieve serial ordering within domains. Before beginning, transactions fetch a ticket for the domain. After completion, they try to redeem such ticket. Redeeming succeds if the ticket's version is equal to the last ticket's version + 1. Otherwise, it fails, the transaction is rolled back and must be repeated. This can be summarized as follows:

1. Begin transaction
2. Get ticket
3. Execute transaction
4. Redeem ticket
    4.1. If ok, done
    4.2. Otherwise, rollback and repeat

Note that one may use a different terminology if similarity to Boundary is a concern. 

#### Options

| option | description | applicable when |
| ------ | ----------- | --------------- |
| WithOplogKeyID | ID of the key used to sign *oplogs*. Oplogs are signed before being written to DB | Set at DB creation, can be overwritten per operation |
| WithOplog | Write an oplog after completing the operation. The operation fails if oplog writing fails. | At write operations (create, update, delete) |
| WithOperation | Fills the `Operation` argument with the DB operation. It describes the operation, so that it can be replicated in another DB | At write operations (create, update, delete) |

#### Ticketting system

Tickets are defined per domain (ie. there is one DB table per domain for tickets) and have unique version within the domain. One can **get** a ticket for a domain, having the latest redeemed ticket's version + 1 as version, or **redeem** a given ticket. A ticket redeem fails if the ticket's version is not equal to the latest redeemed ticket's version + 1, which can happen if a concurrent operation happened for the same domain (ie. when two transactions get the same version number, only one may succeed to ensure consistent ordering of transactions). The version number is attributed to the corresponding oplog entry. 

#### Integration within the DB layer



