# go-sqlite3-aesgcm

An AES-256-GCM authenticated-encryption VFS for [ncruces/go-sqlite3](https://github.com/ncruces/go-sqlite3).

Sibling to [go-sqlite3-xchacha](https://github.com/alvarolm/go-sqlite3-xchacha): same VFS shape and API surface, swaps the cipher for AES-256-GCM. Pick this one on hardware with AES-NI / PMULL for hardware-accelerated throughput; pick the XChaCha sibling on platforms without AES hardware (some WASM / old ARM).

> [!CAUTION]
> - not reviewed, use a your own risk, prefer tested implementations, like https://utelle.github.io/SQLite3MultipleCiphers/
> - kdf uses constant salt, use raw keys instead

implementations like these are easier to implements thanks to the work of https://github.com/ncruces

## Install

```sh
go get github.com/alvarolm/go-sqlite3-aesgcm
```

## Usage

Importing the package registers a VFS named `aesgcm`. With `database/sql` pools, supply the key via a per-connection init hook so both `reserve_bytes` and the key PRAGMA apply to every pooled connection:

```go
import (
    "github.com/ncruces/go-sqlite3"
    "github.com/ncruces/go-sqlite3/driver"
    aesgcm "github.com/alvarolm/go-sqlite3-aesgcm"
)

init := func(c *sqlite3.Conn) error {
    if err := aesgcm.ReserveBytes(c); err != nil {
        return err
    }
    return c.Exec(`PRAGMA textkey = 'my passphrase'`)
}

db, err := driver.Open("file:mydb.db?vfs=aesgcm", init)
```

### Key parameters / pragmas

- `key` — raw 32 bytes
- `hexkey` — 64 hex digits
- `textkey` — passphrase (Argon2id KDF, 64 MiB / t=3 / p=4)

URI-based key delivery only works against a database that was already created with the init-hook pattern above; on a brand-new database without `ReserveBytes`, page 1 is written with `reserve_bytes == 0` and every subsequent open fails with `NOTADB`.

## Security

- **Main DB pages:** AES-256-GCM AEAD, 192-bit random nonce per page, 128-bit GCM tag, page number and page-1 header authenticated as AAD.
- **Plaintext header:** bytes 0..100 of page 1 (the SQLite file header) are stored in the clear and bound as AAD. This leaks metadata (magic string, page size, change counter, user_version, etc.) but enables the PRAGMA-after-open flow. If this is unacceptable for your threat model, use upstream `adiantum`/`xts` instead.
- **Journal / WAL / subjournal / transient DB:** AES-256-GCM AEAD per 4096-byte logical block, stored as 4136-byte physical blocks preceded by an 18-byte plaintext prologue holding a format version and a per-file random 128-bit fileID. AAD binds role byte, fileID, and block number — both cross-role swaps (WAL ↔ journal) **and** same-role cross-file replay are rejected.
- **Why 192-bit nonces:** AES-GCM's default 96-bit nonce places the random-nonce birthday bound at ~2⁴⁸ encryptions per key. Extending the nonce to 192 bits via `cipher.NewGCMWithNonceSize` pushes that bound to ~2⁹⁶ — effectively unbreakable at any realistic workload scale.

See the package doc comment in `api.go` for full details.

## Credits

Made using [Claude Code](https://claude.com/claude-code).
