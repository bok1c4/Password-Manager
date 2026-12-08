# Password-Manager

Terminal password manager: an AES-256 key per entry, sealed with GnuPG to each device allowed to read it. C++20, PostgreSQL.

`systems` · `C++20` `OpenSSL` `gpgme` `PostgreSQL` · [![ci](https://github.com/bok1c4/Password-Manager/actions/workflows/ci.yml/badge.svg)](https://github.com/bok1c4/Password-Manager/actions/workflows/ci.yml) · [bok1c4.com](https://bok1c4.com/#work)

## What it is

Password Manager (`pwmgr`) is a terminal password manager written in C++20. It keeps its entries in PostgreSQL and encrypts each password with its own random AES-256 key. That key is then encrypted with GnuPG to the public key of every device allowed to read the entry, so the database only ever holds ciphertext, and a password can be read only on a machine that holds a matching GPG secret key. Several devices can share one database, each with its own GPG key, and an entry can be shared with all devices or with a chosen subset. The program has an interactive menu and a scriptable command line. Devices reach a shared database over the local network with TLS, or from anywhere through a Tor onion service; [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) walks through both. Per the git history, the first version dates from July 2025, the current code is a rewrite from June 2026, and multi-device sharing was added the same month.

## How it works

### Components

The code is one static library, `pwmgr_core` (`src/core/`), linked into two programs: the CLI `pwmgr` (`src/cli/`) and the test runner `pwmgr_tests` (`tests/`).

```mermaid
flowchart LR
  USER(["User at a terminal"])
  subgraph CLI["src/cli (pwmgr)"]
    MAIN["main.cpp"]
    CMD["commands.cpp<br/>run_command"]
    SCR["screens.cpp<br/>ScreenManager + screens"]
    TERM["terminal.cpp<br/>prompts, clipboard, generator"]
  end
  subgraph CORE["src/core (pwmgr_core)"]
    CFG["config::ConfigManager"]
    SHR["sharing (rewrap.cpp)<br/>KeyStore engines"]
    ENC["crypto::Encryptor"]
    AES["crypto aes / envelope / base64"]
    GPG["crypto gpg (gpgme)"]
    REPO["db::Repository (libpqxx)"]
  end
  CONF[("config.json")]
  KEYRING[("GnuPG keyring<br/>+ gpg-agent / pinentry")]
  PG[("PostgreSQL")]

  USER --> MAIN
  MAIN --> CFG --> CONF
  MAIN --> CMD
  MAIN --> SCR
  SCR --> CMD
  SCR --> TERM
  CMD --> SHR
  CMD --> ENC
  SCR --> SHR
  SCR --> ENC
  SHR --> AES
  SHR --> GPG
  SHR --> REPO
  ENC --> AES
  ENC --> GPG
  GPG --> KEYRING
  CMD --> REPO
  SCR --> REPO
  REPO --> PG
```

- **`main.cpp`** resolves one config file, connects to PostgreSQL, applies the additive migration, warns if the GPG secret key for the configured fingerprint is missing, and then either runs a subcommand (`run_command`) or starts the menu loop.
- **`config::ConfigManager`** (`src/core/config/`) reads `config.json` from `PWMGR_CONFIG`, else `$XDG_CONFIG_HOME/pwmgr/config.json`, else `~/.config/pwmgr/config.json`. It holds the connection string, an optional device name and the GPG key references; the first public key with a fingerprint is this device's recipient. `effective_db_connection` adds `PWMGR_DB_PASSWORD` when the key=value connection string has no password.
- **`db::Repository`** (`src/core/db/`) owns one libpqxx connection. Every query that takes a value is parameterised, and each method runs its own transaction. At start it checks whether the `enc_version` column and the device tables exist, and each method works on a database without them (the contract is written out in `repository.h`).
- **`crypto`** (`src/core/crypto/`): `aes.cpp` has AES-256-GCM encrypt and decrypt and the legacy AES-256-CBC decrypt (OpenSSL EVP); `envelope.cpp` tells the two blob formats apart; `gpg.cpp` wraps gpgme for encrypt, decrypt, key inspection, import and export; `Encryptor` combines them to decrypt one entry; `SecureBytes` wipes key bytes when it goes out of scope.
- **`sharing`** (`src/core/sharing/rewrap.cpp`) holds the multi-device engines: write an entry for all devices or for a chosen set, grant one entry to one device, enroll a device into every entry shared with all devices, rotate one entry or all of them. They work through a `KeyStore` interface. `RepositoryKeyStore` forwards to `db::Repository`; the tests use an in-memory one (`tests/fake_keystore.h`).
- **`cli`**: `commands.cpp` implements the subcommands, and the menu screens in `screens.cpp` call the same functions for device management. `terminal.cpp` has the prompts, the password generator (20 characters in the menu, rejection sampling over `RAND_bytes` to avoid modulo bias), connection-string redaction and clipboard copy through `wl-copy`, `xclip` or `xsel`.

### Data model

`scripts/schema.sql` creates the tables; the program adds to them but never drops anything.

| Table | What it holds |
|---|---|
| `passwords` | `password` (the encrypted blob), `aes_key` (the AES key encrypted with GPG to one recipient, kept for older databases), `note` (the label, in plain text), `created_at`, `enc_version` (1 or 2), `all_devices` (the sharing scope: true if shared with all devices, false if with a chosen subset) |
| `devices` | One row per device: `name`, 40-character `fingerprint`, armored `public_key`, `status` (`active` or `revoked`), `enrolled_at`, `revoked_at` |
| `password_keys` | The access matrix: one GPG-encrypted copy of an entry's AES key per (entry, device) pair. Deleting an entry deletes its rows |
| `schema_migrations` | Applied migration versions (1, 2 and 3) |
| `user_public_keys` | Created by the schema; the current program does not read or write it |

Two blob formats live in `passwords.password`:

- **v1**, from the 2025 program: `base64(IV ‖ AES-256-CBC ciphertext)`. It is only ever decrypted, never written.
- **v2**, every new write: `"v2:" ‖ base64(nonce ‖ AES-256-GCM ciphertext ‖ tag)`.

### Storing a new entry

`pwmgr entry add --note <label> [--devices a,b]` reads the password from stdin; the menu's Generate screen stores a generated one the same way.

```mermaid
sequenceDiagram
  participant U as User
  participant C as cli (commands.cpp)
  participant S as sharing
  participant G as crypto gpg (gpgme)
  participant R as db::Repository
  participant P as PostgreSQL

  U->>C: entry add --note label (password on stdin)
  C->>S: store_new_entry (all active devices) or store_new_entry_for (subset)
  S->>R: active_devices()
  R->>P: SELECT ... FROM devices WHERE status='active'
  S->>G: import each device's stored public key, check its fingerprint
  S->>S: K = 32 random bytes, blob = v2 prefix + AES-256-GCM(password, K)
  S->>G: encrypt K to the lowest-id device in the set (for passwords.aes_key)
  S->>G: encrypt K to each device in the set
  S->>R: insert_entry_with_keys(blob, aes_key, note, wraps)
  R->>P: one transaction: INSERT passwords, INSERT password_keys per device
  C-->>U: prints the new entry id
```

With no registered devices (a database before `pwmgr migrate`), the key is encrypted only to this device's configured fingerprint and no `password_keys` rows are written.

### Reading an entry

`pwmgr entry show <id>`, or Show and Copy in the menu:

1. `Repository::get_entry` loads the blob.
2. `Repository::wrapped_key_for` looks up this device's copy of the key in `password_keys` (joined to an active device with this fingerprint). If there is none, it falls back to `passwords.aes_key`.
3. `Encryptor::decrypt` asks gpgme to decrypt the key. GnuPG uses the local keyring, and gpg-agent asks for the passphrase through pinentry; the program never sees it.
4. The `v2:` prefix selects GCM, which rejects a changed blob or a wrong key; without it the blob is decrypted as v1 CBC.
5. The plaintext is printed (stdout carries nothing else), shown on the terminal's alternate screen, or copied to the clipboard, and the program's copy is wiped with `OPENSSL_cleanse`. A clipboard copy is cleared after 20 seconds.

### Devices

- `pwmgr migrate` creates `devices` and `password_keys` if missing, registers this machine as the first ("founding") device only when the table is empty, and copies every existing `passwords.aes_key` into `password_keys` for it. It then adds `passwords.all_devices` and fills it in once: an entry that some active device holds no `password_keys` row for becomes "shared with a subset", every other entry "shared with all devices". It runs only when asked (or with `PWMGR_MIGRATE_V2=1`), never on a normal start.
- `pwmgr entry add` records the entry as shared with all devices; `entry add --devices a,b` records it as shared with that subset.
- `pwmgr device add <name> <pubkey.asc> --fpr <40 hex>` reads the key file, inspects it without importing it, and refuses it if it holds secret-key material or its fingerprint differs from the one given (exit code 3). It then registers the device and encrypts to it the key of every entry shared with all devices (`rewrap_all_to_device`), one entry at a time; entries shared with a subset are left to their chosen devices, and a second run skips entries already done. An entry this device cannot decrypt is skipped with a warning naming it, the rest are finished, and the command exits 1. `pwmgr rewrap` does the same for every active device, which completes an enrollment that stopped halfway.
- `pwmgr device revoke <name>` marks the device revoked and deletes its `password_keys` rows in one transaction, then rotates (`--rotate`), skips rotation (`--no-rotate`), or asks.
- `pwmgr rotate` gives every entry a new AES key, re-encrypts it as v2 (so v1 rows are upgraded), and encrypts the new key to the entry's current active readers, one transaction per entry. A device that kept an old key can no longer use it.
- `pwmgr entry grant <id> <device>` adds one device to one entry and keeps its scope. `pwmgr entry revoke <id> <device>` records the entry as shared with a subset, so enrollment never gives it back, then removes the device and rotates that entry; it refuses to remove the last reader.
- `pwmgr status` and `pwmgr entry list` show how many entries each device can decrypt and which devices can read each entry. `status` recommends `rewrap` only when an entry shared with all devices is missing an active device.
- On a database where `pwmgr migrate` has not added `all_devices` yet, every entry counts as shared with all devices, and `device add`, `rewrap` and `entry revoke` print a hint to run it.

## Design decisions

Each point says why, as the code and its comments show it. Points marked *(inferred)* are my reading and are not stated in the repository.

- **One AES key per entry, wrapped with GPG.** The bulk encryption is AES; GPG only ever encrypts 32-byte keys. The secret key and its passphrase stay with GnuPG and gpg-agent, so the program never stores or reads a passphrase. Sharing an entry with another device means encrypting one small key again, not the password.
- **A versioned blob that old rows can never be mistaken for.** New blobs start with `v2:`, and `:` is not a base64 character, so a v1 row can never begin with the prefix (`envelope.h`). The v1 decrypt is kept byte-for-byte as the 2025 program wrote it, because existing rows depend on it.
- **Authenticated encryption for new writes.** v2 uses AES-256-GCM, so a changed ciphertext or a wrong key fails with an error instead of returning garbage; the tests check both. v1 CBC had no such check.
- **Migrations only add, and the big one is opt-in.** The startup migration adds `enc_version` with a default, under a 5 s lock timeout and a 30 s statement timeout. If it fails, the program warns and carries on. Migration v2 runs only through `pwmgr migrate`. The repository checks which columns and tables exist, so the same binary works on old and new schemas.
- **One config file, and it fails loudly.** The config comes from one absolute path, and a missing file is an error: the program never writes a default, which "could repoint your data" (`config.cpp`). Saving validates first and replaces the file atomically (temporary file, `fsync`, `rename`, mode 0600).
- **The database password stays out of the config.** It comes from `~/.pgpass` or `PWMGR_DB_PASSWORD` (`docs/ROTATION.md`, `scripts/rotate-db-password.sh`). A `postgres://` URI is never edited; libpq reads the password itself.
- **No hidden reader.** The `aes_key` column is encrypted to the lowest-id device in the entry's own set, not always to the founding device, so a device left out of an entry cannot read it through that column (commit a84f584, and a test).
- **Fingerprints are checked, not trusted.** `device add` needs the fingerprint given separately ("verify it OUT-OF-BAND"), inspects the key before anything is imported, and refuses secret-key material. Before every encryption to a set of devices, `ensure_device_keys_local` imports each stored key again and compares it with the stored fingerprint, so a swapped key in the database is refused.
- **Revocation ends in rotation.** Deleting a device's rows does not take back keys it already decrypted, so revoke offers a rotation, warns "Revocation INCOMPLETE" without one, and prints what to do outside the database (its onion access key and the shared database password).
- **Each entry records whether it is shared with all devices.** Without it, enrolling a device could not tell an entry it should receive from one that was deliberately shared with fewer devices, and `rewrap` gave left-out devices access again. The owner chose the column and the backfill rule on 2026-12-07; the backfill runs once, because running it again would mark an interrupted enrollment as a deliberate exclusion.
- **Rotation keeps each entry's readers.** `rotate_all` encrypts each new key to the entry's current active readers, not to every device, so a rotation never widens access. One transaction per entry keeps every entry consistent if it stops halfway.
- **Secrets are wiped after use.** Key bytes live in `SecureBytes`, which calls `OPENSSL_cleanse`; decrypted passwords are wiped after printing; Show uses the alternate screen so the password does not stay in the scrollback; the clipboard tool gets the password on stdin, never in its arguments.
- **A scriptable surface with fixed exit codes.** 0 success, 1 failure, 2 usage error or missing consent, 3 fingerprint mismatch. stdout carries only the result (an id, a password, a table), and every message goes to stderr. Destructive commands need `--yes`, `--rotate` or `--no-rotate` when stdin is not a terminal. `scripts/test-two-devices.sh` drives this surface.
- **Tests without real secrets.** The sharing engines take a `KeyStore`, so the whole multi-device lifecycle runs against an in-memory store with throwaway passphrase-less keys in a temporary `GNUPGHOME`. Tests that need a database or a real key run only with `--gated`, and the database tests refuse any database whose name does not contain `test`.
- **One database role shared by all devices.** `scripts/rotate-db-password.sh` calls this "the shared-role decision D3": every enrolled device knows the same Postgres password, which is why revocation asks for it to be rotated. *(Inferred: one role keeps the server setup to a single `pg_hba` line and one `.pgpass` entry per device.)*
- **Arch Linux for the container.** The `Dockerfile` builds on Arch "because the app needs libpqxx 8.x (C++20), which matches the upstream dev environment". Distributions that still ship libpqxx 6 or 7 need the Docker build or libpqxx 8 built from source.

## Running it

You need a C++20 compiler, `make` or CMake 3.20+, `pkg-config`, **libpqxx 8** with libpq, gpgme, OpenSSL, a PostgreSQL server, and GnuPG with a key pair and a working pinentry.

```bash
# Arch Linux
sudo pacman -S --needed gcc make pkgconf libpqxx postgresql-libs openssl gpgme gnupg pinentry
```

```bash
# Fedora
sudo dnf install gcc-c++ make pkgconf-pkg-config libpqxx-devel libpq-devel gpgme-devel openssl-devel gnupg2 pinentry
```

### Build and test

```bash
make            # build/make/pwmgr and build/make/pwmgr_tests
make test       # unit tests: no database, no real keys
```

```bash
cmake --preset debug && cmake --build build/debug      # ASan + UBSan build
ctest --test-dir build/debug                          # the same unit tests under the sanitizers
```

`cmake --preset release` builds with `-O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong`.

Other test targets (`Makefile`):

| Target | What it does | Needs |
|---|---|---|
| `make test-scripts` | Sandboxed tests of the network scripts; `psql`, `pg_dump` and `systemctl` are stubs | bash, openssl, python3; run as a normal user (one test checks a file root can always write) |
| `make test-devices` | Two simulated devices in Docker: create, enroll, revoke, rotate | Docker |
| `make test-net` | TLS refusal tests against a throwaway Postgres | Docker |
| `make test-staging` | Restores the latest dump into `pwmgr_test`, migrates it and checks the passwords table is unchanged | a dump from `scripts/backup.sh`, a built `pwmgr` |

The gated tests run with `build/make/pwmgr_tests --gated`: the database tests need `PWMGR_TEST_DB` pointing at a database whose name contains `test`; the backward-compatibility test needs `PWMGR_COMPAT_PASSWORD` and `PWMGR_COMPAT_AESKEY` (paths to a captured v1 row) and your GPG passphrase.

### Set up

1. Create the database and its tables. Either run Postgres in Docker (`docker compose up -d db` publishes port 5432 and loads `scripts/schema.sql` on first start; change `POSTGRES_PASSWORD` in `docker-compose.yml` first), or on your own server:

   ```bash
   sudo -u postgres createuser pwmgr --pwprompt
   sudo -u postgres createdb pwmgr --owner pwmgr
   psql "host=localhost dbname=pwmgr user=pwmgr" -f scripts/schema.sql
   ```

2. Have a GPG key pair with a passphrase (`gpg --full-generate-key`) and export its public key. Back up the secret key offline: it is the only thing that can decrypt the vault (`scripts/export-key.sh --help`).

3. Copy `config.example.json` to `~/.config/pwmgr/config.json`, `chmod 600` it, and fill in `db_connection` (without a password: put it in `~/.pgpass` or `PWMGR_DB_PASSWORD`) and the full 40-character fingerprint in `public_keys[0].fingerprint`.

4. Run it:

   ```bash
   ./build/make/pwmgr              # interactive menu
   ./build/make/pwmgr migrate      # once, to register this machine as the first device
   ./build/make/pwmgr help         # every subcommand and exit code
   ```

`docker compose run --rm app` runs the CLI itself in a container, with `~/.gnupg` mounted and `docker/config.json` (copied from `docker/config.example.json`) as its config; decryption there needs pinentry to work on the container's terminal, so the compose file recommends a native CLI with only the database in Docker.

More: [docs/USAGE.md](docs/USAGE.md) (daily use), [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) (more devices, LAN with TLS, Tor onion service), [docs/ROTATION.md](docs/ROTATION.md) (key and password rotation, recovery). `scripts/backup.sh` and `scripts/restore.sh` back up the database outside the repository and restore into a throwaway database first.

## Scaling and next steps

Everything in this section is a proposal: none of it is built. The program serves one person's devices, and the repository holds no load measurements, so the limits below are read from the code, not measured.

### Bottlenecks visible in the code

| Where | What limits it | Proposed step |
|---|---|---|
| GPG calls per write | Every new entry or password change imports and checks the public key of each device in its set (`ensure_device_keys_local`), then encrypts the AES key once per device plus once for `aes_key`. Each gpgme operation starts a `gpg` process. | Import and check device keys once per run (or when `devices` changes) instead of on every write. |
| Rotate and enroll | `rotate_all` and `rewrap_all_to_device` work through entries one by one: one GPG decrypt and one to N+1 GPG encrypts per entry, each in its own transaction. Time grows with entries × devices. | Batch the database writes; run the GPG encrypts for one entry in parallel. Keep one transaction per entry so a stop halfway stays safe. |
| Listing and search | `list_notes` and `wrap_pairs` read whole tables on every screen render. `search_notes` uses `ILIKE '%term%'`, which no ordinary index can serve. | Page the list; add a trigram index (`pg_trgm`) on `note` if the vault grows large. |
| One connection, one role | Each process holds one connection, and every device logs in as the same Postgres role, so the database cannot tell devices apart or limit what each may change. | A role per device, with row-level security so a device can only change rows it can read. Revocation would then drop the role instead of rotating a shared password. |
| Plain-text labels | `passwords.note` is stored unencrypted, so whoever can read the database sees every label. | Encrypt notes like passwords and search after decrypting, or store a keyed hash for exact-match lookup. |

### Known limits

- The migration's backfill judges existing entries by who can read them: an entry deliberately shared with a subset that happened to include every active device counts as shared with all devices, and a later `device add` gives it to the new device.
- An entry shared with all devices that the enrolling device cannot decrypt is skipped; another device that can read it has to run `pwmgr rewrap`.
- Revoking a device does not take back keys it already decrypted; only a rotation makes them useless.
- There is no server program and no web or mobile client: every device runs the CLI against the shared Postgres database.
- `docker compose up -d db` publishes Postgres on port 5432 of every host interface with the placeholder password from `docker-compose.yml`; it is meant for a local machine.
- The menu's "Encryption / keys" screen is read-only; changing keys means editing the config (`docs/ROTATION.md` describes re-wrapping to a new key by hand).

### Next steps

- Let `entry list` show each entry's scope, and add a command to change it.
- Run the gated database tests in CI against a Postgres service container.
- Per-device database roles and encrypted notes, as in the table above.

## License

MIT
