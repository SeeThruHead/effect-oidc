import { AccountProvider } from "@effect-oidc/provider/account/AccountProvider"
import { GrantRefused, Grants, type GrantsUnavailable } from "@effect-oidc/provider/grant/Grants"
import { ClientId } from "@effect-oidc/provider/identifier/Ids"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Records, type Address } from "@effect-oidc/provider/storage/Records"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import * as SqlRecords from "@effect-oidc/provider/sql/SqlRecords"
import { BunCrypto } from "@effect/platform-bun"
import { PgliteClient } from "@effect/sql-pglite"
import { SqliteClient } from "@effect/sql-sqlite-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { DateTime, Effect, Exit, Fiber, Layer, Option, Queue, Schema } from "effect"
import { account, callback, issuer, scopes } from "../support/Provider.ts"

const specs = new URL("../../../specs/races/", import.meta.url)

const textOf = (file: string) => Bun.file(new URL(file, specs)).text()

const Request = Schema.Literals(["redeem", "rotate", "revoke"])
type Request = typeof Request.Type

const Case = Schema.Struct({
  name: Schema.String,
  redeemedBefore: Schema.Boolean,
  requests: Schema.Array(Request),
  events: Schema.Array(Schema.Tuple([Schema.Literals(["read", "commit"]), Schema.Int])),
  outcomes: Schema.Array(Schema.String),
  finish: Schema.Struct({
    active: Schema.Boolean,
    redeemed: Schema.Boolean,
    generation: Schema.Int,
  }),
})
type Case = typeof Case.Type

const cases = Schema.decodeSync(Schema.fromJsonString(Schema.Array(Case)))(
  await textOf("races.json"),
)

const client = ClientId.make("web")

type Gate = { readonly go: Queue.Queue<void>; readonly done: Queue.Queue<void> }

const makeGate = Effect.gen(function* () {
  const gate: Gate = { go: yield* Queue.unbounded<void>(), done: yield* Queue.unbounded<void>() }

  return gate
})

const through = <A, E>({ done, go }: Gate, effect: Effect.Effect<A, E>) =>
  Queue.take(go).pipe(Effect.andThen(effect), Effect.ensuring(Queue.offer(done, undefined)))

const gated = (real: Records["Service"], gate: Gate): Records["Service"] => {
  const held = <A, E>({ table }: Address, effect: Effect.Effect<A, E>) =>
    table === "grants" ? through(gate, effect) : effect

  return {
    ...real,
    find: (address) => held(address, real.find(address)),
    replace: (address, expected, value) => held(address, real.replace(address, expected, value)),
  }
}

const grantsOver = (records: Records["Service"]) =>
  Effect.provide(
    Grants,
    Grants.layer.pipe(
      Layer.provide(Layer.succeed(Records, records)),
      Layer.provide(ProviderConfig.layer({ issuer })),
      Layer.provide(AccountProvider.layerStatic([account])),
      Layer.provide(Secrets.layer),
      Layer.provide(BunCrypto.layer),
    ),
  )

const isRefused = Schema.is(GrantRefused)

const succeeded: { readonly [R in Request]: string } = {
  redeem: "Redeemed",
  rotate: "Rotated",
  revoke: "done",
}

const outcomeOf = (request: Request, exit: Exit.Exit<unknown, unknown>): string =>
  Exit.match(exit, {
    onSuccess: () => succeeded[request],
    onFailure: () =>
      Option.match(Option.filter(Exit.findErrorOption(exit), isRefused), {
        onNone: () => "failed",
        onSome: ({ reason }) => reason,
      }),
  })

const opened = Effect.fnUntraced(function* (grants: Grants["Service"], redeemedBefore: boolean) {
  const at = yield* DateTime.now
  const grant = yield* grants.open({
    client,
    signIn: { account: account.id, at },
    scopes,
    binding: { redirectUri: RedirectUri.make(callback) },
  })
  const code = yield* grants.issueCode(grant)
  const token = yield* grants.issueRefreshToken(grant)
  const redemption = { code, client, redirectUri: callback, verifier: Option.none() }
  if (redeemedBefore) yield* grants.redeem(redemption)

  return { grant, token, redemption }
})

type Opened = Effect.Success<ReturnType<typeof opened>>

const send = (
  grants: Grants["Service"],
  request: Request,
  { grant, redemption, token }: Opened,
): Effect.Effect<unknown, GrantRefused | GrantsUnavailable> => {
  switch (request) {
    case "redeem":
      return grants.redeem(redemption)
    case "rotate":
      return grants.rotate({ token, client })
    case "revoke":
      return grants.revoke(grant.id)
  }
}

const replay = Effect.fn(function* (scenario: Case) {
  const records = yield* Records
  const base = yield* grantsOver(records)
  const start = yield* opened(base, scenario.redeemedBefore)
  const actors = yield* Effect.forEach(
    scenario.requests,
    Effect.fnUntraced(function* (request) {
      const gate = yield* makeGate
      const grants = yield* grantsOver(gated(records, gate))
      const fiber = yield* Effect.forkChild(Effect.exit(send(grants, request, start)))

      return { gate, fiber, request }
    }),
  )
  yield* Effect.forEach(scenario.events, ([, index]) => {
    const actor = actors[index]
    if (actor === undefined) return Effect.die("no such actor")

    return Effect.andThen(Queue.offer(actor.gate.go, undefined), Queue.take(actor.gate.done))
  })
  const outcomes = yield* Effect.forEach(actors, ({ fiber, request }) =>
    Effect.map(Fiber.join(fiber), (exit) => outcomeOf(request, exit)),
  )
  const finish = yield* base.granted(start.token)

  assert.deepStrictEqual(outcomes, scenario.outcomes)
  assert.deepStrictEqual(
    {
      active: finish.status === "Active",
      redeemed: finish.code === "Redeemed",
      generation: finish.generation,
    },
    scenario.finish,
  )
})

const stores = {
  memory: Records.layerMemory,
  SQLite: SqlRecords.layer.pipe(
    Layer.provide(SqliteClient.layer({ filename: ":memory:" })),
    Layer.orDie,
  ),
  PostgreSQL: SqlRecords.layer.pipe(Layer.provide(PgliteClient.layer({})), Layer.orDie),
}

describe.each(Object.entries(stores))("%s", (name, store) => {
  layer(store)(`races in ${name}`, (replayed) => {
    replayed.effect.each(cases.map((each) => [each.name, each] as const))("%s", ([, scenario]) =>
      replay(scenario),
    )
  })
})

describe("the race model", () => {
  it.effect("is the one these interleavings were exported from; otherwise run specs/check.sh", () =>
    Effect.gen(function* () {
      const [model, checked] = yield* Effect.promise(() =>
        Promise.all([textOf("Races.lean"), textOf("checked-sources.json")]),
      )
      const digest = new Bun.CryptoHasher("sha256").update(model).digest("hex")

      assert.include(checked, digest)
    }),
  )

  it("exported every interleaving", () => {
    assert.strictEqual(cases.length, 210)
  })
})
