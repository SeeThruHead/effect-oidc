import { assert, describe, it, layer } from "@effect/vitest"
import { Context, Effect, Exit, Layer, Option, Ref, Schema } from "effect"
import { ScopeSources } from "../account/Scopes.ts"
import { ExtensionKinds } from "../authorization/RequestExtensions.ts"
import { Features } from "../feature/Features.ts"
import * as Installed from "../testing/Installed.ts"
import { clientWith, grantWith, presentedWith, scopesNamed } from "../testing/Samples.ts"
import { TokenRules } from "../token/TokenRules.ts"
import { ResourceIndicators } from "./ResourceIndicators.ts"
import { Resource, ResourceId, Resources, ResourcesUnavailable, named } from "./Resources.ts"

const resource = (id: string, scopes: readonly [string, ...ReadonlyArray<string>]): Resource =>
  Schema.decodeSync(Resource)({ id, scopes })

const jobs = resource("https://jobs.example", ["jobs:read", "jobs:write"])

const mail = resource("https://mail.example", ["mail"])

const empty = resource("https://empty.example", ["nothing"])

class Down extends Context.Service<Down, Ref.Ref<boolean>>()(
  "@effect-oidc/provider/resource-indicators/test/Down",
) {
  static readonly layer = Layer.effect(Down, Ref.make(false))
}

const Breakable = Layer.effect(
  Resources,
  Effect.map(Down, (isDown) =>
    Resources.of({
      all: Effect.flatMap(Ref.get(isDown), (down) =>
        down ? new ResourcesUnavailable({ cause: "down" }) : Effect.succeed([jobs, mail, empty]),
      ),
    }),
  ),
)

const Live = ResourceIndicators.layer.pipe(
  Layer.provide(Breakable),
  Layer.provideMerge(Down.layer),
  Layer.provideMerge(Features.layer),
)

const whileDown = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.flatMap(Down, (isDown) =>
    Effect.acquireUseRelease(
      Ref.set(isDown, true),
      () => effect,
      () => Ref.set(isDown, false),
    ),
  )

const read = Effect.fnUntraced(function* (asked: string, scopes = "openid jobs:read mail") {
  const kind = yield* Installed.entry(ExtensionKinds, "resource")
  const { parameters } = presentedWith(asked === "" ? {} : { resource: asked })

  return yield* kind.read({ client: clientWith(), parameters, scopes: scopesNamed(scopes) })
})

const ruled = Effect.fnUntraced(function* (options: {
  readonly stored?: Schema.Json
  readonly asked?: string
  readonly scopes?: string
}) {
  const rule = yield* Installed.entry(TokenRules, "resource")
  const { asked, scopes = "openid jobs:read mail", stored } = options

  return yield* rule({
    client: clientWith(),
    grant: grantWith(stored === undefined ? {} : { extensions: { resource: stored } }),
    scopes: scopesNamed(scopes),
    presented: presentedWith(asked === undefined ? {} : { resource: asked }),
  })
})

const refused = (options: Parameters<typeof ruled>[0]) =>
  Effect.map(Effect.flip(ruled(options)), ({ _tag }) => _tag)

const both = `${jobs.id} ${mail.id}`

layer(Live)("a request for one API", (test) => {
  test.effect("is kept with the grant, each API once", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* read(""), Option.none())
      assert.deepStrictEqual(yield* read(jobs.id), Option.some([jobs.id]))
      assert.deepStrictEqual(yield* read(`${both} ${jobs.id}`), Option.some([jobs.id, mail.id]))
    }),
  )

  test.effect.each(["https://unknown.example", "not a uri", "/relative", empty.id])(
    "is refused for %s",
    Effect.fn(function* (asked) {
      const error = yield* Effect.flip(read(asked))

      assert.strictEqual(error._tag, "InvalidTarget")
    }),
  )

  test.effect("is told to nobody, and not asked about again", () =>
    Effect.gen(function* () {
      const kind = yield* Installed.entry(ExtensionKinds, "resource")

      assert.isFalse(kind.asksEveryTime)
      assert.deepStrictEqual(kind.describe([jobs.id]), [])
    }),
  )

  test.effect("cannot be read while the APIs are not known", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(whileDown(read(jobs.id)))

      assert.strictEqual(error._tag, "ServerError")
    }),
  )
})

layer(Live)("a token", (test) => {
  test.effect("for no API in particular is as it was", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* ruled({}), {})
      assert.deepStrictEqual(yield* ruled({ stored: "nonsense" }), {})
    }),
  )

  test.effect("for an API has its audience and its scopes", () =>
    Effect.gen(function* () {
      const one = { scopes: jobs.scopes, claims: { aud: jobs.id } }

      assert.deepStrictEqual(yield* ruled({ asked: jobs.id }), one)
      assert.deepStrictEqual(yield* ruled({ stored: [jobs.id] }), one)
      assert.deepStrictEqual(yield* ruled({ stored: [jobs.id, mail.id], asked: jobs.id }), one)
      assert.deepStrictEqual(yield* ruled({ stored: [jobs.id, mail.id] }), {
        scopes: [...jobs.scopes, ...mail.scopes],
        claims: { aud: [jobs.id, mail.id] },
      })
    }),
  )

  test.effect("is only for those that were granted, and with something to do there", () =>
    Effect.gen(function* () {
      const tags = yield* Effect.all([
        refused({ stored: [mail.id], asked: jobs.id }),
        refused({ asked: empty.id }),
        refused({ asked: "https://unknown.example" }),
        refused({ stored: [empty.id] }),
        refused({ stored: ["https://gone.example"] }),
      ])

      tags.map((tag) => assert.strictEqual(tag, "InvalidTarget"))
    }),
  )

  test.effect("loses an API that has nothing left for it, beside one that has", () =>
    Effect.gen(function* () {
      const kept = yield* ruled({ stored: [jobs.id, mail.id], scopes: "openid mail" })

      assert.deepStrictEqual(kept, { scopes: mail.scopes, claims: { aud: mail.id } })
    }),
  )

  test.effect("is not given while the APIs are not known", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* whileDown(refused({ asked: jobs.id })), "ServerError")
    }),
  )
})

layer(Live)("the scopes of the APIs", (test) => {
  test.effect("are known, and are none while the APIs are not", () =>
    Effect.gen(function* () {
      const source = yield* Installed.entry(ScopeSources, "resource")

      assert.deepStrictEqual(yield* source, {
        "jobs:read": [],
        "jobs:write": [],
        mail: [],
        nothing: [],
      })
      assert.deepStrictEqual(yield* whileDown(source), {})
    }),
  )
})

describe("APIs that are fixed", () => {
  it.effect("are found by their id", () =>
    Effect.gen(function* () {
      const resources = yield* Resources
      const all = yield* resources.all

      assert.deepStrictEqual(named(all, jobs.id), Option.some(jobs))
      assert.deepStrictEqual(named(all, ResourceId.make("https://gone.example")), Option.none())
    }).pipe(Effect.provide(Resources.layerStatic([jobs, mail]))),
  )

  it.effect("may not share a scope", () =>
    Effect.gen(function* () {
      const sharing = resource("https://other.example", ["mail", "mail", "more"])
      const error = yield* Effect.flip(
        Effect.provide(Resources, Resources.layerStatic([jobs, mail, sharing])),
      )

      assert.deepStrictEqual(error.scopes, ["mail"])
      assert.strictEqual(error.message, "more than one resource has mail")
    }),
  )

  it.effect("may say one scope twice", () =>
    Effect.gen(function* () {
      const twice = resource("https://other.example", ["more", "more"])
      const { all } = yield* Effect.provide(Resources, Resources.layerStatic([twice]))

      assert.deepStrictEqual(yield* all, [twice])
    }),
  )

  it.each([
    ["https://api.example/v1?x=1", true],
    ["urn:api:one", true],
    ["https://api.example#part", false],
    ["relative", false],
    ["https://api.example/a b", false],
    [`https://api.example/${"x".repeat(1024)}`, false],
  ])("%s is the id of one: %s", (text, expected) => {
    assert.strictEqual(Exit.isSuccess(Schema.decodeExit(ResourceId)(text)), expected)
  })
})
