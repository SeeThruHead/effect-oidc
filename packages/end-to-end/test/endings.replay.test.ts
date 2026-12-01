import { Endings, type Ending } from "@effect-oidc/provider/account/Endings"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Sessions, type Started } from "@effect-oidc/provider/session/Sessions"
import * as SqlRecords from "@effect-oidc/provider/sql/SqlRecords"
import { Records } from "@effect-oidc/provider/storage/Records"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { BunCrypto } from "@effect/platform-bun"
import { PgliteClient } from "@effect/sql-pglite"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { DateTime, Effect, HashMap, Layer, Option, Ref, Schema } from "effect"
import { issuer } from "../support/Provider.ts"

const specs = new URL("../../../specs/endings/", import.meta.url)

const textOf = (file: string) => Bun.file(new URL(file, specs)).text()

const Step = Schema.Literals(["start", "finish", "end", "raise", "renew"])

const Case = Schema.Struct({
  name: Schema.String,
  events: Schema.Array(Schema.Tuple([Step, Schema.Int])),
  stands: Schema.Array(Schema.Boolean),
})
type Case = typeof Case.Type

const cases = Schema.decodeSync(Schema.fromJsonString(Schema.Array(Case)))(
  await textOf("endings.json"),
)

const remembering = <A>() => Ref.make(HashMap.empty<number, A>())

const recall = <A>(memory: Ref.Ref<HashMap.HashMap<number, A>>, actor: number) =>
  Effect.map(Ref.get(memory), HashMap.get(actor))

const remember = <A>(memory: Ref.Ref<HashMap.HashMap<number, A>>, actor: number, value: A) =>
  Ref.update(memory, HashMap.set(actor, value))

const replay = Effect.fnUntraced(function* ({ events, name, stands }: Case) {
  const endings = yield* Endings
  const sessions = yield* Sessions
  const account = AccountId.make(name.replaceAll(/[^a-z0-9]+/g, "-"))
  const pending = yield* remembering<number>()
  const started = yield* remembering<Started>()
  const raised = yield* remembering<Ending>()

  const finish = Effect.fnUntraced(function* (actor: number) {
    const asOf = yield* Effect.flatMap(recall(pending, actor), Effect.fromOption)
    const at = yield* DateTime.now
    yield* remember(started, actor, yield* sessions.start({ account, at, asOf }))
  })

  const renew = Effect.fnUntraced(function* (actor: number) {
    const { session } = yield* Effect.flatMap(recall(started, actor), Effect.fromOption)
    const ending = yield* Effect.flatMap(recall(raised, actor), Effect.fromOption)
    yield* sessions.renew(session, ending)
  })

  const take = Effect.fnUntraced(function* ([step, actor]: Case["events"][number]) {
    switch (step) {
      case "start":
        return yield* remember(pending, actor, (yield* endings.of(account)).times)
      case "finish":
        return yield* finish(actor)
      case "end":
        return yield* Effect.asVoid(endings.endAccount(account))
      case "raise":
        return yield* remember(raised, actor, yield* endings.endAccount(account))
      case "renew":
        return yield* renew(actor)
    }
  })

  const isStanding = Effect.fnUntraced(function* (_: boolean, actor: number) {
    const own = yield* recall(started, actor)
    if (Option.isNone(own)) return false

    return Option.isSome(yield* sessions.find(own.value.token))
  })

  yield* Effect.forEach(events, take, { discard: true })

  return yield* Effect.forEach(stands, isStanding)
})

const stores = {
  memory: Records.layerMemory,
  SQLite: SqlRecords.layer.pipe(
    Layer.provide(SqliteClient.layer({ filename: ":memory:" })),
    Layer.orDie,
  ),
  PostgreSQL: SqlRecords.layer.pipe(Layer.provide(PgliteClient.layer({})), Layer.orDie),
}

const over = (records: Layer.Layer<Records>) =>
  Layer.mergeAll(Sessions.layer, Endings.layer).pipe(
    Layer.provide(ProviderConfig.layer({ issuer })),
    Layer.provide(Secrets.layer),
    Layer.provide(records),
    Layer.provide(BunCrypto.layer),
  )

Object.entries(stores).map(([store, records]) =>
  layer(over(records), { timeout: "60 seconds" })(`sign-ins and endings on ${store}`, (test) => {
    test.effect.each(cases)(
      "$name",
      Effect.fnUntraced(function* (each) {
        assert.deepStrictEqual(yield* replay(each), each.stands)
      }),
    )
  }),
)

describe("the model of endings", () => {
  it.effect("was checked as it is now", () =>
    Effect.gen(function* () {
      const [model, checked] = yield* Effect.promise(() =>
        Promise.all([textOf("Endings.lean"), textOf("checked-sources.json")]),
      )

      assert.include(checked, new Bun.CryptoHasher("sha256").update(model).digest("hex"))
    }),
  )

  it("exported every interleaving", () => {
    assert.strictEqual(cases.length, 60)
  })
})
