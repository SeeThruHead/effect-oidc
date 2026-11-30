# Storing state and keys

Everything a provider remembers goes through one service, `Records`: versioned rows in named tables, changed by
compare-and-swap. `Records.layerMemory` is for tests. `SqlRecords.layer` keeps them in two SQL tables it makes itself, on
any `effect/sql` client. [`src/stored`](../apps/examples/src/stored) puts it on SQLite, with signing keys that rotate.

## What is kept

Codes, tokens and session secrets are kept only as SHA-256 hashes, so a copy of the database signs nobody in. Rows that
run out carry the time; `Records.layerPurge` removes them. A code, token or session past its time is refused, purged or not.

| Kept until removed                        | Runs out                                                    |
| ----------------------------------------- | ----------------------------------------------------------- |
| clients, consents, registrations          | codes, access and refresh tokens, grants                    |
| signing keys, until their tokens are over | sessions, interactions, pushed requests                     |
| people, groups, passkeys (the product's)  | DPoP proofs and nonces, client assertions, messages to send |

## Keys

`RotatingKeys.layer` makes a key for each algorithm, publishes the next one `announceFor` before it signs, signs with it
for `rotateEvery`, and publishes it for `keepFor` after. Private keys are wrapped with `wrappingKey` at rest. Losing the
wrapping key loses the signing keys: nobody loses an account, but nothing can be signed until new keys are made.

`KeyStore.layerStatic` takes keys of yours, and `KeyStore.layerGenerated` makes them at the start and forgets them.

## More than one server

Servers may share a database. Every change that must happen once, such as redeeming a code, is one compare-and-swap, and
the interleavings of racing requests are replayed against memory, SQLite and PostgreSQL in the tests. Work that is sent
out (logout, CIBA) is claimed for thirty seconds by the server that sends it. The product also syncs directories and
apps, one at a time within one server, so run one server of it.

## Backups

`SqlBackup` reads and writes the tables you name, in JSON lines, between any two SQL clients. Leave out what runs out:
restoring an old session or token brings it back to life.

## Your own store

Implement `Records`: `insert`, `put`, `find`, `tagged`, `replace`, `remove` and `purge`. `replace` must write only if the
version is still the one that was read. The race model's exported cases in `specs/races` can be run against it, as the
tests do for the stores here.
