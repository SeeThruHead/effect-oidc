import { Grants } from "@effect-oidc/provider/grant/Grants"
import { ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Records } from "@effect-oidc/provider/storage/Records"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import * as SqlRecords from "@effect-oidc/provider/sql/SqlRecords"
import { PgliteClient } from "@effect/sql-pglite"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { assert, describe, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Option, type Schema } from "effect"
import { SqlClient } from "effect/sql"
import { account, callback, layer as providerLayer, scopes } from "../support/Provider.ts"

const Sqlite = SqlRecords.layer.pipe(
  Layer.provideMerge(SqliteClient.layer({ filename: ":memory:" })),
  Layer.orDie,
)

const Pglite = SqlRecords.layer.pipe(Layer.provideMerge(PgliteClient.layer({})), Layer.orDie)

const at = (hours: number) => DateTime.add(DateTime.makeUnsafe(0), { hours })

const record = (key: string, value: Schema.Json, tags: ReadonlyArray<string> = []) => ({
  table: "things",
  key,
  value,
  tags,
  expiresAt: at(1),
})

const client = ClientId.make("web")

const contract = (name: string, store: Layer.Layer<Records>) =>
  layer(store)(`records in ${name}`, (it) => {
    it.effect("are found as they were written, and only where they were written", () =>
      Effect.gen(function* () {
        const records = yield* Records
        const value = { text: "é\"'", list: [1, null, true], nested: { deep: {} } }
        const inserted = yield* records.insert(record("a", value))
        const found = yield* records.find({ table: "things", key: "a" })
        const elsewhere = yield* records.find({ table: "others", key: "a" })

        assert.isTrue(inserted)
        assert.deepStrictEqual(Option.getOrThrow(found), { key: "a", value, version: 0 })
        assert.isTrue(Option.isNone(elsewhere))
      }),
    )

    it.effect("are inserted once and replaced by put", () =>
      Effect.gen(function* () {
        const records = yield* Records
        const address = { table: "things", key: "b" }
        const first = yield* records.insert(record("b", 1, ["old"]))
        const second = yield* records.insert(record("b", 2))
        yield* records.put(record("b", 3, ["new"]))
        yield* records.put(record("b2", 4))
        const found = yield* records.find(address)
        const old = yield* records.tagged("things", "old")
        const fresh = yield* records.tagged("things", "new")

        assert.deepStrictEqual([first, second], [true, false])
        assert.deepStrictEqual(Option.getOrThrow(found), { key: "b", value: 3, version: 1 })
        assert.deepStrictEqual(old, [])
        assert.deepStrictEqual(
          fresh.map(({ key }) => key),
          ["b"],
        )
      }),
    )

    it.effect("change only from the version that was read", () =>
      Effect.gen(function* () {
        const records = yield* Records
        const address = { table: "things", key: "c" }
        yield* records.insert(record("c", "one"))
        const won = yield* records.replace(address, 0, "two")
        const lost = yield* records.replace(address, 0, "three")
        const missing = yield* records.replace({ table: "things", key: "none" }, 0, "x")
        const found = yield* records.find(address)

        assert.deepStrictEqual([won, lost, missing], [true, false, false])
        assert.deepStrictEqual(Option.getOrThrow(found), { key: "c", value: "two", version: 1 })
      }),
    )

    it.effect("have one winner of a race for one version", () =>
      Effect.gen(function* () {
        const records = yield* Records
        yield* records.insert(record("race", 0))
        const wins = yield* Effect.forEach(
          Array.from({ length: 20 }, (_, index) => index),
          (index) => records.replace({ table: "things", key: "race" }, 0, index),
          { concurrency: "unbounded" },
        )

        assert.strictEqual(wins.filter((won) => won).length, 1)
      }),
    )

    it.effect("are removed with their tags", () =>
      Effect.gen(function* () {
        const records = yield* Records
        const address = { table: "things", key: "d" }
        yield* records.insert(record("d", 1, ["removed"]))
        const removed = yield* records.remove(address)
        const again = yield* records.remove(address)
        const tagged = yield* records.tagged("things", "removed")

        assert.deepStrictEqual([removed, again], [true, false])
        assert.deepStrictEqual(tagged, [])
      }),
    )

    it.effect("are purged when they run out, and kept when they never do", () =>
      Effect.gen(function* () {
        const records = yield* Records
        yield* records.purge(at(5))
        const { expiresAt: _, ...forever } = record("forever", 1, ["p"])
        yield* records.insert({ ...record("soon", 1, ["p"]), expiresAt: at(6) })
        yield* records.insert({ ...record("later", 1, ["p"]), expiresAt: at(8) })
        yield* records.insert(forever)
        const purged = yield* records.purge(at(7))
        const left = yield* records.tagged("things", "p")

        assert.strictEqual(purged, 1)
        assert.sameMembers(
          left.map(({ key }) => key),
          ["later", "forever"],
        )
      }),
    )
  })

const races = (name: string, store: Layer.Layer<Records>) =>
  layer(providerLayer({ records: store }))(`grants in ${name}`, (it) => {
    const opened = Effect.gen(function* () {
      const grants = yield* Grants

      return yield* grants.open({
        client,
        signIn: { account: account.id, at: yield* DateTime.now },
        scopes,
        binding: { redirectUri: RedirectUri.make(callback) },
      })
    })

    it.effect("redeem one code once, however many ask", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const grant = yield* opened
        const code = yield* grants.issueCode(grant)
        const exits = yield* Effect.forEach(
          Array.from({ length: 20 }),
          () =>
            Effect.exit(
              grants.redeem({ code, client, redirectUri: callback, verifier: Option.none() }),
            ),
          { concurrency: "unbounded" },
        )
        const token = yield* grants.issueAccessToken(grant, scopes)
        const refused = yield* Effect.flip(grants.access(token))

        assert.strictEqual(exits.filter((exit) => exit._tag === "Success").length, 1)
        assert.include(refused, { reason: "Revoked" })
      }),
    )

    it.effect("rotate one refresh token once, however many ask", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const grant = yield* opened
        const token = yield* grants.issueRefreshToken(grant)
        const exits = yield* Effect.forEach(
          Array.from({ length: 20 }),
          () => Effect.exit(grants.rotate({ token, client })),
          { concurrency: "unbounded" },
        )

        assert.strictEqual(exits.filter((exit) => exit._tag === "Success").length, 1)
      }),
    )
  })

const stores = { memory: Records.layerMemory, SQLite: Sqlite, PostgreSQL: Pglite }

describe.each(Object.entries(stores))("%s", (name, store) => {
  contract(name, store)
  races(name, store)
})

layer(Sqlite)("a database that fails", (it) => {
  it.effect("is a records error that names the operation", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const sql = yield* SqlClient.SqlClient
      yield* sql`DROP TABLE oidc_records`
      const error = yield* Effect.flip(records.find({ table: "things", key: "a" }))

      assert.include(error, { _tag: "RecordsError", operation: "find" })
    }),
  )
})
