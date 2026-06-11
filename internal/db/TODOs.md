# TODOs - GORM DB Abstraction

### 1. Options

- ~~`WithOplogKey` - current version requires key bytes for oplog key; one may leverage a key name to ref in app root keys instead~~

### 2. Error handling

- Rework retryable errors in `db_test.go`
- Check whether we should define package-level errors to match DB errors

### 3. Oplogs

- ~~Redefine `Oplog` type in proto~~
- ~~Includes `wrapping_key_id`, removes `Wrapper`~~

- ~~Setup the root for MACing at the DB level~~
- ~~Option: DB has a raw key and a backend~~