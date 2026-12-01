import { KeyStore } from "@effect-oidc/provider/keys/KeyStore"
import { Records } from "@effect-oidc/provider/storage/Records"
import { Sessions } from "@effect-oidc/provider/session/Sessions"
import { BunServices } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Array, DateTime, Effect, FileSystem, Layer, Order } from "effect"
import { backUp, keptTables, passingTables, restore } from "../src/app/Backup.ts"
import * as Database from "../src/app/Database.ts"
import { Settings } from "../src/app/Settings.ts"
import { Clients } from "../src/clients/Clients.ts"
import { Users } from "../src/users/Users.ts"
import { profile } from "./Domain.ts"
import * as Product from "./Product.ts"

const OPENING = /(?:Table\.make(?:Secret)?|Outbox\.make|Waiting\.make)[^"]*"([a-z-]+)"/g

const sources = new URL("../../../", import.meta.url).pathname

const tablesIn = Effect.fnUntraced(function* (directory: string) {
  const files = yield* FileSystem.FileSystem
  const entries = yield* files.readDirectory(directory, { recursive: true })
  const paths = entries
    .filter((path) => /^(?:[a-z-]+\/)?src\/.*\.ts$/.test(path))
    .filter((path) => !path.endsWith(".test.ts"))
  const texts = yield* Effect.forEach(paths, (path) => files.readFileString(`${directory}/${path}`))

  return texts.flatMap((text) => Array.fromIterable(text.matchAll(OPENING)).map(([, name]) => name))
})

layer(Product.layer.pipe(Layer.provideMerge(BunServices.layer)))("a backup", (it) => {
  it.effect("takes a side on every table there is", () =>
    Effect.gen(function* () {
      const shipped = yield* tablesIn(`${sources}packages`)
      const own = yield* tablesIn(`${sources}apps/product`)
      const named = Array.sort(
        Array.dedupe([...shipped, ...own].filter((name) => name !== undefined)),
        Order.String,
      )

      assert.deepStrictEqual(Array.sort([...keptTables, ...passingTables], Order.String), named)
    }),
  )

  it.effect("brings a new installation what lasts, with keys that sign, and no sessions", () =>
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const directory = yield* files.makeTempDirectoryScoped()
      const file = `${directory}/backup`
      const settings = yield* Settings
      const { user } = yield* Product.person("kept")
      const keys = yield* KeyStore
      const published = yield* keys.published
      const count = yield* Effect.provide(
        backUp(file),
        Database.layer.pipe(Layer.provide(Layer.succeed(Settings, settings))),
      )
      const twice = yield* Effect.flip(
        Effect.provide(
          backUp(file),
          Database.layer.pipe(Layer.provide(Layer.succeed(Settings, settings))),
        ),
      )
      const moved = Settings.of({ ...settings, database: `sqlite:${directory}/new.db` })
      const Moved = Layer.succeed(Settings, moved)
      const restored = yield* Effect.provide(
        restore(file),
        Layer.fresh(Database.layer).pipe(Layer.provide(Moved)),
      )
      const there = yield* Effect.gen(function* () {
        const users = yield* Users
        const clients = yield* Clients
        const sessions = yield* Sessions
        const at = yield* DateTime.now

        return {
          users: yield* users.list,
          clients: yield* clients.list,
          sessions: yield* sessions.ofAccount(user.id),
          keys: yield* Effect.flatMap(KeyStore, (store) => store.published),
          signing: yield* Effect.flatMap(KeyStore, (store) => store.signing("ES256")),
          at,
        }
      }).pipe(Effect.provide(Layer.fresh(Product.onSettings(Moved))), Effect.scoped)

      assert.strictEqual(restored, count)
      assert.strictEqual(twice._tag, "PlatformError")
      assert.deepStrictEqual(there.users.map(({ username }) => username).toSorted(), [
        "admin",
        profile("kept").username,
      ])
      assert.deepStrictEqual(there.sessions, [])
      assert.sameMembers(
        there.keys.map(({ kid }) => kid),
        published.map(({ kid }) => kid),
      )
      assert.strictEqual(there.signing.algorithm, "ES256")
    }),
  )

  it.effect("is refused while something it has not heard of is in the database", () =>
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const directory = yield* files.makeTempDirectoryScoped()
      const records = yield* Records
      const settings = yield* Settings
      yield* records.put({ table: "novel", key: "a", value: 1, tags: [] })
      const refused = yield* Effect.flip(
        Effect.provide(
          backUp(`${directory}/backup`),
          Database.layer.pipe(Layer.provide(Layer.succeed(Settings, settings))),
        ),
      )
      yield* records.remove({ table: "novel", key: "a" })

      assert.include(refused.message, "whether to keep novel")
    }),
  )
})
