import { Grants } from "@effect-oidc/provider/grant/Grants"
import { ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Records } from "@effect-oidc/provider/storage/Records"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import * as SqlRecords from "@effect-oidc/provider/sql/SqlRecords"
import { PgliteClient } from "@effect/sql-pglite"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { assert, describe, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Option } from "effect"
import { account, callback, layer as providerLayer, scopes } from "../support/Provider.ts"

const Sqlite = SqlRecords.layer.pipe(
  Layer.provideMerge(SqliteClient.layer({ filename: ":memory:" })),
  Layer.orDie,
)

const Pglite = SqlRecords.layer.pipe(Layer.provideMerge(PgliteClient.layer({})), Layer.orDie)

const client = ClientId.make("web")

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
  races(name, store)
})
