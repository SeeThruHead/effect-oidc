import { Endings } from "@effect-oidc/provider/account/Endings"
import { Subjects } from "@effect-oidc/provider/account/Subjects"
import type { AuthorizationRequest } from "@effect-oidc/provider/authorization/AuthorizationRequest"
import { Authentication, Client } from "@effect-oidc/provider/client/Client"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import * as Features from "@effect-oidc/provider/feature/Features"
import { HeldSignIn } from "@effect-oidc/provider/held-sign-in/HeldSignIn"
import { AccountId, BrowserToken, ClientId, Subject } from "@effect-oidc/provider/identifier/Ids"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import {
  type HolderUnavailable,
  SignInHolders,
  type Found,
  type SignInHolder,
} from "@effect-oidc/provider/interaction/SignInHolders"
import { Sessions, type Started } from "@effect-oidc/provider/session/Sessions"
import type { Records } from "@effect-oidc/provider/storage/Records"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Fiber, Layer, Option, Queue, Ref, Schema } from "effect"
import { callback, issuer } from "../support/Provider.ts"
import { stores } from "../support/Stores.ts"

const specs = new URL("../../../specs/held/", import.meta.url)

const textOf = (file: string) => Bun.file(new URL(file, specs)).text()

const Step = Schema.Literals(["start", "hold", "look", "take", "confirm", "drop", "end"])

const Case = Schema.Struct({
  name: Schema.String,
  events: Schema.Array(Schema.Tuple([Step, Schema.Int])),
  stands: Schema.Array(Schema.Boolean),
})
type Case = typeof Case.Type

const cases = Schema.decodeSync(Schema.fromJsonString(Schema.Array(Case)))(
  await textOf("held.json"),
)

type Gate = { readonly looked: Queue.Queue<void>; readonly go: Queue.Queue<void> }

class Gates extends Context.Service<Gates, Ref.Ref<Readonly<Record<string, Gate>>>>()(
  "@effect-oidc/end-to-end/test/Gates",
) {
  static readonly layer = Layer.effect(Gates, Ref.make<Readonly<Record<string, Gate>>>({}))
}

const Gated = Layer.effect(
  Subjects,
  Effect.map(Gates, (gates) =>
    Subjects.of({
      types: ["public"],
      of: Effect.fnUntraced(function* (client, account) {
        const all = yield* Ref.get(gates)
        const gate = all[client.name]
        if (gate !== undefined) {
          yield* Queue.offer(gate.looked, undefined)
          yield* Queue.take(gate.go)
        }

        return Subject.make(account)
      }),
    }),
  ),
)

const clientNamed = (name: string) =>
  Client.make({
    id: ClientId.make("web"),
    name,
    application: "Web",
    authentication: Authentication.cases.Public.make({}),
    redirectUris: [RedirectUri.make(callback)],
    grantTypes: ["authorization_code"],
    responseTypes: ["code"],
    scopes: [],
    consent: "Implicit",
    pkce: "Required",
    idTokenAlgorithm: "ES256",
    metadata: {},
  })

const request: AuthorizationRequest = {
  client: ClientId.make("web"),
  responseType: "code",
  target: { client: ClientId.make("web"), redirectUri: RedirectUri.make(callback), mode: "query" },
  scopes: [],
  prompts: [],
}

const holderOf = Effect.gen(function* () {
  const holders = yield* Features.view(SignInHolders)

  return yield* Effect.flatMap(holders.find("held"), Effect.fromOption)
})

const takerOf = Effect.fnUntraced(function* (
  holder: SignInHolder,
  name: string,
  browser: BrowserToken,
) {
  const gates = yield* Gates
  const sessions = yield* Sessions
  const gate: Gate = { looked: yield* Queue.unbounded<void>(), go: yield* Queue.unbounded<void>() }
  const running = yield* Ref.make(Option.none<Fiber.Fiber<Found, HolderUnavailable>>())
  const started = yield* Ref.make(Option.none<Started>())
  yield* Ref.update(gates, (all) => ({ ...all, [name]: gate }))

  const taking = holder
    .take({ client: clientNamed(name), browser, request, session: Option.none() })
    .pipe(Effect.ensuring(Queue.offer(gate.looked, undefined)))

  const look = Effect.gen(function* () {
    yield* Ref.set(running, Option.some(yield* Effect.forkChild(taking)))
    yield* Queue.take(gate.looked)
  })

  const found = Effect.gen(function* () {
    const fiber = yield* Effect.flatMap(Ref.get(running), Effect.fromOption)

    return yield* Fiber.join(fiber)
  })

  const take = Effect.andThen(Queue.offer(gate.go, undefined), Effect.asVoid(found))

  const confirm = Effect.gen(function* () {
    const result = yield* found
    if (result._tag !== "Taken") return

    const session = yield* sessions.start(result.signIn)
    const isConfirmed = yield* result.confirm(session.session)
    if (!isConfirmed) yield* sessions.end(session.session)
    yield* Ref.set(started, Option.some(session))
  })

  const stands = Effect.gen(function* () {
    const own = yield* Ref.get(started)
    if (Option.isNone(own)) return false

    return Option.isSome(yield* sessions.find(own.value.token))
  })

  return { look, take, confirm, stands }
})

const replay = Effect.fnUntraced(function* ({ events, name, stands }: Case) {
  const endings = yield* Endings
  const sessions = yield* Sessions
  const holder = yield* holderOf
  const id = name.replaceAll(/[^a-z0-9]+/g, "-")
  const account = AccountId.make(id)
  const browser = BrowserToken.make(id.slice(-43).padStart(43, "b"))
  const began = yield* Ref.make(0)
  const takers = yield* Effect.forEach(stands, (_, taker) =>
    takerOf(holder, `${id}-${taker}`, browser),
  )

  const holding = Effect.gen(function* () {
    const at = yield* DateTime.now
    const asOf = yield* Ref.get(began)
    yield* holder.hold({ browser, request, signIn: { account, at, asOf } })
  })

  const dropping = Effect.gen(function* () {
    const open = yield* holder.drop(browser)
    yield* Effect.transposeOption(Option.map(open, sessions.end))
  })

  const step = Effect.fnUntraced(function* ([kind, taker]: Case["events"][number]) {
    const actor = yield* Effect.fromOption(Option.fromUndefinedOr(takers[taker]))
    switch (kind) {
      case "start":
        return yield* Ref.set(began, (yield* endings.of(account)).times)
      case "hold":
        return yield* holding
      case "drop":
        return yield* dropping
      case "end":
        return yield* Effect.asVoid(endings.endAccount(account))
      default:
        return yield* actor[kind]
    }
  })

  yield* Effect.forEach(events, step, { discard: true })

  return yield* Effect.forEach(takers, (taker) => taker.stands)
})

const over = (records: Layer.Layer<Records>) =>
  Layer.mergeAll(HeldSignIn.layer, Endings.layer).pipe(
    Layer.provideMerge(Sessions.layer),
    Layer.provide(Gated),
    Layer.provideMerge(Gates.layer),
    Layer.provideMerge(Features.Features.layer),
    Layer.provide(ProviderConfig.layer({ issuer })),
    Layer.provide(Secrets.layer),
    Layer.provide(records),
    Layer.provide(BunCrypto.layer),
  )

Object.entries(stores).map(([store, records]) =>
  layer(over(records), { timeout: "60 seconds" })(`held sign-ins on ${store}`, (test) => {
    test.effect.each(cases)(
      "$name",
      Effect.fnUntraced(function* (each) {
        assert.deepStrictEqual(yield* replay(each), each.stands)
      }),
    )
  }),
)

describe("the model of held sign-ins", () => {
  it.effect("was checked as it is now", () =>
    Effect.gen(function* () {
      const [model, checked] = yield* Effect.promise(() =>
        Promise.all([textOf("Held.lean"), textOf("checked-sources.json")]),
      )

      assert.include(checked, new Bun.CryptoHasher("sha256").update(model).digest("hex"))
    }),
  )

  it("exported every interleaving", () => {
    assert.strictEqual(cases.length, 198)
  })
})
