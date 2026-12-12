import { assert, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Option, Redacted, Ref, Schema } from "effect"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Reply, answer as reply } from "../endpoint/Endpoint.ts"
import {
  InteractionGone,
  InteractionsUnavailable,
  SignInHeld,
} from "../interaction/Interactions.ts"
import * as InteractionRoutes from "../pages/InteractionRoutes.ts"
import { Pages } from "../pages/Pages.ts"
import { issuer } from "../testing/Samples.ts"
import * as Web from "../testing/Web.ts"
import { Answer, Step, StepId } from "./Step.ts"
import { StepFlow } from "./StepFlow.ts"
import * as StepRoutes from "./StepRoutes.ts"

const FRONT = "https://login.example"

const idOf = (letter: string): string => letter.repeat(43)

const signIn = Step.cases.SignIn.make({
  id: StepId.make("one"),
  app: { name: "App" },
  expiresAt: DateTime.makeUnsafe(0),
  uiLocales: [],
  reason: "first",
  methods: ["password"],
})

const given = Ref.makeUnsafe<ReadonlyArray<readonly [string, Answer]>>([])

const Flow = Layer.mock(StepFlow, {
  current: ({ visit }) => {
    if (visit.interaction === idOf("g"))
      return new InteractionGone({ next: "https://app.example/start" })
    if (visit.interaction === idOf("d")) return new InteractionsUnavailable({ cause: "down" })

    return Effect.succeed(signIn)
  },
  answer: ({ visit }, step, answer) =>
    visit.interaction === idOf("g")
      ? new InteractionGone({})
      : Effect.as(
          Ref.update(given, (all) => [...all, [step, answer] as const]),
          Step.cases.Continue.make({
            location: `${issuer}/interaction/x/continue`,
          }),
        ),
  finish: ({ interaction }) => {
    if (interaction === idOf("g")) return new InteractionGone({})
    if (interaction === idOf("h")) return new SignInHeld({ app: "App" })

    return Effect.succeed(
      reply(Reply.cases.Redirect.make({ location: "https://app.example/cb?code=c" })),
    )
  },
})

const Live = Web.Web.serving(
  StepRoutes.layer({ origins: [FRONT] }).pipe(
    Layer.provide(InteractionRoutes.layerOptions({ stateCookie: false })),
    Layer.provide(Pages.layer),
    Layer.provide(Flow),
    Layer.provide(ProviderConfig.layer({ issuer })),
  ),
)

const path = (letter: string) => `${StepRoutes.API}/${idOf(letter)}`

const posted = (body: Schema.Json, headers: Readonly<Record<string, string>> = {}) =>
  Web.send(path("i"), {
    method: "POST",
    headers: { origin: issuer, "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  })

const answered = { step: "one", answer: { _tag: "Password", username: "ada", password: "pw" } }

layer(Live)("the sign-in API", (it) => {
  it.effect("shows the step it is on, not to be kept", () =>
    Effect.gen(function* () {
      const { body, headers, status } = yield* Web.send(path("i"), {
        headers: { "user-agent": "a browser" },
      })

      assert.strictEqual(status, 200)
      assert.strictEqual(headers.get("cache-control"), "no-store")
      assert.deepStrictEqual(JSON.parse(body), {
        _tag: "SignIn",
        id: "one",
        app: { name: "App" },
        expiresAt: "1970-01-01T00:00:00.000Z",
        uiLocales: [],
        reason: "first",
        methods: ["password"],
      })
    }),
  )

  it.effect("says when it is gone, and when it cannot answer", () =>
    Effect.gen(function* () {
      const gone = yield* Web.send(path("g"))
      const down = yield* Web.send(path("d"))

      assert.deepStrictEqual(
        [gone.status, JSON.parse(gone.body)],
        [410, { _tag: "Gone", next: "https://app.example/start" }],
      )
      assert.deepStrictEqual([down.status, JSON.parse(down.body)._tag], [503, "Failed"])
      const late = yield* Web.send(path("g"), {
        method: "POST",
        headers: { origin: issuer, "content-type": "application/json" },
        body: JSON.stringify({ step: "one", answer: { _tag: "Deny" } }),
      })
      assert.deepStrictEqual([late.status, JSON.parse(late.body)], [410, { _tag: "Gone" }])
    }),
  )

  it.effect("takes an answer as JSON, from here or the front end it was told of", () =>
    Effect.gen(function* () {
      yield* Ref.set(given, [])
      const here = yield* posted(answered)
      const front = yield* posted(answered, {
        origin: FRONT,
        "content-type": "application/json; charset=utf-8",
      })
      const all = yield* Ref.get(given)

      assert.deepStrictEqual([here.status, JSON.parse(here.body)._tag], [200, "Continue"])
      assert.strictEqual(here.headers.get("access-control-allow-origin"), null)
      assert.strictEqual(front.headers.get("access-control-allow-origin"), FRONT)
      assert.strictEqual(front.headers.get("access-control-allow-credentials"), "true")
      assert.strictEqual(all.length, 2)
      assert.deepStrictEqual(
        all.map(([step, answer]) => [
          step,
          Answer.guards.Password(answer) && Redacted.value(answer.password),
        ]),
        [
          ["one", "pw"],
          ["one", "pw"],
        ],
      )
    }),
  )

  it.effect("refuses one from elsewhere, or not JSON, or not an answer, before acting", () =>
    Effect.gen(function* () {
      yield* Ref.set(given, [])
      const replies = yield* Effect.all([
        posted(answered, { origin: "https://evil.example" }),
        Web.send(path("i"), {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        }),
        posted(answered, { "content-type": "application/x-www-form-urlencoded" }),
        Web.send(path("i"), { method: "POST", headers: { origin: issuer }, body: "x" }),
        posted({ step: "one", answer: { _tag: "Magic" } }),
        Web.send(path("i"), {
          method: "POST",
          headers: { origin: issuer, "content-type": "application/json" },
          body: "{not json",
        }),
      ])

      assert.deepStrictEqual(
        replies.map(({ body, status }) => [status, JSON.parse(body).problem.code]),
        Array.from({ length: 6 }, () => [400, "not_allowed"]),
      )
      assert.deepStrictEqual(yield* Ref.get(given), [])
    }),
  )

  it.effect("lets only the front end it was told of ask first", () =>
    Effect.gen(function* () {
      const front = yield* Web.send(path("i"), { method: "OPTIONS", headers: { origin: FRONT } })
      const other = yield* Web.send(path("i"), {
        method: "OPTIONS",
        headers: { origin: "https://evil.example" },
      })

      assert.strictEqual(front.status, 204)
      assert.strictEqual(front.headers.get("access-control-allow-origin"), FRONT)
      assert.strictEqual(front.headers.get("access-control-allow-methods"), "GET, POST")
      assert.strictEqual(other.status, 403)
    }),
  )

  it.effect("finishes at the provider, which sends the browser on to the app", () =>
    Effect.gen(function* () {
      const done = yield* Web.send(`/interaction/${idOf("i")}/continue`)
      const gone = yield* Web.send(`/interaction/${idOf("g")}/continue`)
      const held = yield* Web.send(`/interaction/${idOf("h")}/continue`)

      assert.strictEqual(done.status, 303)
      assert.strictEqual(done.headers.get("location"), "https://app.example/cb?code=c")
      assert.strictEqual(gone.status, 410)
      assert.include(held.body, "You are signed in")
    }),
  )

  it.effect("is not there for an address that is not an interaction", () =>
    Effect.gen(function* () {
      const read = yield* Web.send(`${StepRoutes.API}/short`)
      const written = yield* Web.send(`${StepRoutes.API}/short`, { method: "POST" })

      assert.deepStrictEqual([read.status, written.status], [404, 404])
    }),
  )

  it.effect("is described by an OpenAPI file", () =>
    Effect.gen(function* () {
      const { body, status } = yield* Web.send("/api/v1/openapi.json")
      const described = JSON.parse(body)

      assert.strictEqual(status, 200)
      assert.strictEqual(described.openapi, "3.1.0")
      assert.include(JSON.stringify(described.components.schemas.Step), "ChooseAccount")
      assert.include(JSON.stringify(described.components.schemas.Answered), "PasskeyOptions")
      assert.isTrue(
        Option.isSome(Option.fromUndefinedOr(described.paths[`${StepRoutes.API}/{id}`])),
      )
    }),
  )
})
