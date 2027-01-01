<p align="center">
  <img src="assets/logo/svg/ugarit_framework_logo_dark.svg" alt="Ugarit Framework" width="520" />
</p>

# Ugarit-Framwork (Clean Version 1)

Core OS, cryptography, WAL/recovery, BackupStore, MVCC, and TLS 1.3 kernel for Ugarit.

## Shared MVCC guards

`MvccStore::guard_key()` protects a snapshot-visible key for the transaction.
Several transactions can guard the same table definition while they write
different row keys. An exclusive write to the definition conflicts with another
active guard or a guarded write committed since its snapshot. The guards release
on commit, abort, and transaction destruction. No guard is persisted in WAL or
checkpoints. Replay and snapshot loading require a store with no active transactions.

## Data on pages

The framework keeps data in a file of pages (`PageStore`, `MvccStore::attach_pages()`), and in memory only what is in use.
Blocks are compressed with an LZ method of the Framework and encrypted with AES-256-GCM. A checkpoint writes what
has changed (`write_pages()`), while transactions go on, and can move blocks to make the file smaller or
write everything again for a new key. `WalEngine::retire_old_keys()` then forgets the old ones. Keys and values in the log are encrypted too.
A transaction can need several batches of the log. `LocalKeyStore::set_protector()` encrypts the key store with a `KeyProvider`,
such as `Pkcs11KeyProvider`. Databases without pages open as before.
A backup of the pages is unpacked, compressed again with Zstandard, and encrypted (`BackupOptions::compress`). `zstd.hpp` offers
Zstandard 1.6.0 to programs that use the Framework. Its source is in `third_party/zstd` and is built in.

## Lists that follow the commits

With `MvccStore::append()`, a transaction adds values to a list under a prefix, and the commit gives them their keys,
which have the time of the commit. So a reader that goes on behind the last key it knows misses no value of a transaction that
commits later.

## Several servers with the same data

The framework has the parts for a cluster of servers. `Raft` decides which server is the main one and which transactions
are final, without threads, files and connections of its own. With `MvccStore::join_log()` every transaction is an entry
of a common log, which has the same index on all servers: the main server waits with `commit()` until a majority has the
entry on disk, and the others get it with `append_entries()` and `apply()`. The write-ahead log is this common log, so
nothing is written twice. `LogReader` reads older entries from its files for a server that was away, and `write_copy()`
takes a full copy when the files do not go back so far. Writes on a server that is not the main one fail with
`UGARIT_ERR_READ_ONLY`. A store that does not join a common log works as before.

A server can also keep only some of the keys. A `Placement` says which ones, for each snapshot, and reads the
others from the servers that have them. `begin_at()` reads the state of an entry of the log, so all servers answer for the same moment,
and `hold()` keeps the versions that others still need. All changes stay in the one common log, so a transaction
that changes keys of several servers is there on all of them or on none.

## The parts of a server for data

The framework has what a database server needs and what has nothing to do with its language. All of it is C++ in `ugarit::framework`.

- `StorageEngine` is a folder with a log, checkpoints, pages and keys: it opens and closes it, and does checkpoints, backups, the archive
  of the log, the change of keys and the conversion of format 1. A database inherits from it and answers a few questions, such as
  which log has to stay. `keep_log()` is for the thread that writes checkpoints in time.
- `prepared::Transactions` holds transactions between the two phases of a commit, also after a crash. `removal::stage()` deletes large ranges in small steps.
- `cluster::Cluster` keeps several servers with the same log together on top of `Raft`: votes, entries, copies, checksums and members.
  `cluster::Places` divides the partitions of tables over them. `cluster::Layout` says which keys the rows of a partition have.
- `net::FrameServer` is the server loop for frames or HTTP over TLS 1.3 with SCRAM. It asks its owner through `net::Service`.
  `net::FrameClient` is the other side. `net::Connection` and `net::Listener` are for connections between servers and to others, and `http::Reader` reads requests.
  With `page_for_this_computer` a browser on the same computer gets `Service::page` at the port for frames. `http::StatusPage` makes one that
  shows how the server does, and `HostWatch` measures the processors, memory and disk of the computer.
- `Scheduler`, `StatementLimits`, `MemoryBudget` and `SpillSpace` share out threads, time, memory and encrypted temporary files.
- Small helpers are in `bytes.hpp`, `text.hpp`, `exact_sum.hpp`, `checked_arithmetic.hpp`, `recursion_guard.hpp` and `scram.hpp`.

## Values, tables and formats

These parts know tables and columns, but no SQL. UgaritDB and other programs build on them.

| Headers | What they do |
|---|---|
| `value.hpp`, `logical_types.hpp`, `decimal.hpp`, `times.hpp`, `aggregates.hpp` | Values and rows, types such as DECIMAL and TIMESTAMP, calculation with dates, windows and sums |
| `text_functions.hpp`, `text_search.hpp`, `json.hpp`, `xml.hpp`, `csv.hpp`, `parquet.hpp`, `geometry.hpp`, `earth.hpp`, `vectors.hpp` | Texts, search by words and by nearest vectors, and reading and writing of these formats |
| `keys.hpp`, `value_bytes.hpp`, `filter.hpp`, `indexes.hpp`, `table_indexes.hpp`, `partitions.hpp`, `statistics.hpp` | Values as keys and bytes, all kinds of indexes, and what is known of a table |
| `column_store.hpp`, `column_blocks.hpp`, `batches.hpp`, `row_set.hpp` | Tables stored by columns, calculation with many rows at once, and rows that do not fit in memory |
| `onnx.hpp`, `training.hpp`, `models.hpp` | Models: running, training, and their use for one row |
| `forecasting.hpp` | How a series of numbers goes on in time, with ranges and a check against the past |
| `components.hpp` | The versions of the built-in parts, and which of them have a known security problem |
| `functions.hpp`, `regex.hpp` | Functions for every language: regular expressions, how much two texts are alike, hashes, new IDs, network addresses, angles |
| `cron.hpp` | Schedules as in cron, and when they come next |
| `extensions.hpp` | Extensions in one text file: their version, what they need, the way of an upgrade, and signatures with Ed25519 |
| `extension_hub.hpp` | A folder with extensions and its signed index: search, and the order in which to install what belongs together |
| `released_apis.hpp` | The list of what others may rely on, compared with the code and with the version before |
| `use_log.hpp` | When each object was last read and changed, to find those that nobody uses |
| `kafka.hpp`, `postgres_client.hpp`, `odbc.hpp` | Clients for other servers |
| `alerts.hpp`, `config_file.hpp`, `secret_file.hpp`, `password_rules.hpp`, `options.hpp` | Messages when a number crosses a limit, the settings and passwords of a program, and how long a password must be |

## Bounded catalog maintenance

MvccStore::scan_prefix_page() gives ordered pages of a snapshot. Pages include the caller's pending writes.
Catalog::detach_table() removes metadata under the existing schema fence.
A consumer that uses detach_table() records cleanup in the same transaction
and reclaims the retired table ID's key ranges separately. The existing
Catalog::drop_table() still stages metadata and data deletion together.

## SCRAM verifier lookup

A bounded password derivation queue accepts database-owned provisioning work.
One background worker executes admitted jobs and returns their status through a future.

The C++ API lets a SCRAM server session fetch an existing verifier from
an application-owned catalog. The caller supplies salt, iteration count and
verifier keys. The existing in-memory store constructor continues to work.
The C ABI is unchanged.

## Released APIs

[`released-apis.json`](released-apis.json) lists what other programs may rely on: the functions and types of `ugarit_abi.h`. The C++ headers are not in it
and can change with every version. The test `c11_released_apis_of_framework` fails when the header and the list differ. What is released
keeps its form, and can only get more parts. Before something goes, it is marked with `outdated`, and stays for the whole next main version.
`compare_with_version_before()` finds what breaks this rule. UgaritScript and UgaritDB have lists of their own in the same format.

## Standards & ABI Boundary
- **Paths** are UTF-8 on all systems, also on Windows. `path_of()` and `utf8_of()` convert them for the standard library.
- **Public ABI (`include/ugarit/framework/ugarit_abi.h`)**: Strict ISO C17-compatible subset (`-std=c17`, verified via Python `cffi`), contiguous status codes `0..14`.
- **Internal C (`src/c/*.c`)**: ISO C23 (`-std=c23`, probed via `check_c_source_compiles` for `__STDC_VERSION__ >= 202000L`, single-argument `static_assert`, `bool`, and `nullptr` so both GCC 14.2+ and Clang 18.1+ are supported).
- **Internal C++ (`include/ugarit/framework/*.hpp`, `src/cpp/*.cpp`)**: ISO C++20 (`-std=c++20`), including `StatusDetail` in `status.hpp`.

## Gate C1 Quick Start

Supported systems are Windows 10 version 1903 or newer and Linux, both on x86-64. ARM processors are not tested.
macOS is not supported: the access to files and key devices uses functions that it does not have.

### Windows (MSYS2 CLANG64 & UCRT64)
```sh
# Windows MSYS2 CLANG64 (Clang 23.1.6 + LLD + libc++)
cmake --preset windows-clang-debug
cmake --build --preset windows-clang-debug
ctest --preset windows-clang-debug --output-on-failure

# Windows MSYS2 UCRT64 (GCC 16.2.0)
cmake --preset windows-gcc-debug
cmake --build --preset windows-gcc-debug
ctest --preset windows-gcc-debug --output-on-failure
```

### Linux (Debian 13 / Ubuntu 24.04)
Prerequisites:
- CMake >= 3.24 and Ninja
- Clang >= 18.1 or GCC >= 14.2 (on Ubuntu 24.04, pass `-DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14` since default `gcc` is 13)
- Python 3 with `cffi` (`python3-cffi` or `pip install cffi`)
- `libclang-rt-dev` (required to link `linux-clang-asan` and `linux-clang-tsan`)
- OpenSSL >= 4.0 (for `linux-clang-openssl4`) and SoftHSM2 `libsofthsm2.so` (for `linux-clang-pkcs11`)

```sh
# Standard Linux presets
for p in linux-clang-debug linux-gcc-debug linux-lite-debug linux-clang-release \
         linux-clang-asan linux-clang-tsan; do
  cmake --preset "$p"
  cmake --build --preset "$p"
  ctest --preset "$p" --output-on-failure
done

# Optional OpenSSL 4.x and SoftHSM2 PKCS#11 presets
cmake --preset linux-clang-openssl4 && cmake --build --preset linux-clang-openssl4 && ctest --preset linux-clang-openssl4 --output-on-failure
cmake --preset linux-clang-pkcs11   && cmake --build --preset linux-clang-pkcs11   && ctest --preset linux-clang-pkcs11   --output-on-failure
```
