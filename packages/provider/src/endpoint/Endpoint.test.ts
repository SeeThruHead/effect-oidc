import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import * as Feature from "../feature/Feature.ts"
import * as Endpoint from "./Endpoint.ts"
import * as OAuthError from "./OAuthError.ts"

const description = "why"

describe("an answer", () => {
  it("leaves the session as it is", () => {
    const { session } = Endpoint.answer(Endpoint.Reply.cases.Empty.make({}))

    assert.deepStrictEqual(session, Endpoint.SessionChange.cases.Keep.make({}))
  })

  it("is a document nobody keeps, or one anybody may", () => {
    const { reply } = Endpoint.document({ a: 1 })
    const { reply: published } = Endpoint.published({ a: 1 })

    assert.deepStrictEqual(
      reply,
      Endpoint.Reply.cases.Document.make({ body: { a: 1 }, caching: "Never" }),
    )
    assert.deepStrictEqual(
      published,
      Endpoint.Reply.cases.Document.make({ body: { a: 1 }, caching: "Public" }),
    )
  })

  it("to a failed request says what failed and how to do better", () => {
    const { reply } = Endpoint.failed("Basic")(new OAuthError.InvalidClient({ description }))

    assert.deepStrictEqual(
      reply,
      Endpoint.Reply.cases.Failed.make({
        code: "invalid_client",
        description,
        standing: "Unauthenticated",
        scheme: "Basic",
      }),
    )
  })

  it("to a proof without a nonce brings one", () => {
    const error = new OAuthError.DpopNonceRequired({ description, nonce: "fresh" })
    const { reply } = Endpoint.failed("DPoP")(error)

    assert.deepInclude(reply, { code: "use_dpop_nonce", nonce: "fresh" })
  })

  it("that refuses a person has no scheme", () => {
    const { reply } = Endpoint.refused(new OAuthError.InvalidRequest({ description }))

    assert.deepStrictEqual(
      reply,
      Endpoint.Reply.cases.Refused.make({ code: "invalid_request", description }),
    )
  })
})

const ping: Endpoint.Endpoint = {
  name: "ping",
  path: "/ping",
  methods: ["GET"],
  handle: () => Effect.succeed(Endpoint.answer(Endpoint.Reply.cases.Empty.make({}))),
}

const whole = (features: ReadonlyArray<Feature.Feature>) =>
  Result.getOrThrow(Feature.combineAll(features))

describe("an endpoint", () => {
  it.effect("is added with its part of the discovery document", () =>
    Effect.gen(function* () {
      const feature = whole(Endpoint.features(ping, Effect.succeed({ ping_endpoint: "here" })))
      const [metadata] = Feature.entriesIn(feature, Endpoint.Metadata)
      const told = yield* metadata?.[1] ?? Effect.succeed({})

      assert.deepStrictEqual(Feature.entriesIn(feature, Endpoint.Endpoints), [["ping", ping]])
      assert.deepStrictEqual(told, { ping_endpoint: "here" })
    }),
  )

  it.effect("may have none", () =>
    Effect.gen(function* () {
      const [metadata] = Feature.entriesIn(whole(Endpoint.features(ping)), Endpoint.Metadata)
      const told = yield* metadata?.[1] ?? Effect.succeed({ wrong: true })

      assert.deepStrictEqual(told, {})
    }),
  )
})

const codec = Schema.toCodecJson(Endpoint.Answer)

const written = Schema.encodeEffect(codec)

const read = Schema.decodeUnknownEffect(codec)

const secret = "s".repeat(43)

describe("an answer that travels", () => {
  it.effect.prop(
    "arrives as it left",
    [Endpoint.Answer],
    Effect.fn(function* ([given]) {
      const arrived = yield* Effect.flatMap(written(given), read)

      assert.deepStrictEqual(arrived, given)
    }),
  )

  it.effect.each([
    { _tag: "Document", body: {}, caching: "Sometimes" },
    { _tag: "Document", caching: "Never" },
    { _tag: "Signed" },
    { _tag: "Created" },
    { _tag: "Redirect" },
    { _tag: "AutoSubmit", action: "/a" },
    { _tag: "Interact", interaction: "short" },
    { _tag: "ConfirmLogout", interaction: "short" },
    { _tag: "LoggedOut" },
    { _tag: "Failed", code: "c", description: "d", standing: "Odd", scheme: "Basic" },
    { _tag: "Failed", code: "c", description: "d", standing: "Forbidden", scheme: "Odd" },
    { _tag: "Failed", code: "c", description: "d" },
    { _tag: "Refused", code: "c" },
    { _tag: "Odd" },
  ])(
    "is none with the reply %o",
    Effect.fn(function* (reply) {
      const isRead = yield* Effect.isSuccess(read({ reply, session: { _tag: "Keep" } }))

      assert.isFalse(isRead)
    }),
  )

  it.effect("is none with a session or browser that is none", () =>
    Effect.gen(function* () {
      const reply = { _tag: "Empty" }
      const answers = [
        { reply, session: { _tag: "Start" } },
        { reply, session: { _tag: "Start", session: secret, id: "x" } },
        { reply, session: { _tag: "Odd" } },
        { reply, session: { _tag: "Keep" }, browser: "short" },
        { reply },
      ]
      const areRead = yield* Effect.forEach(answers, (each) => Effect.isSuccess(read(each)))

      assert.deepStrictEqual(areRead, [false, false, false, false, false])
    }),
  )
})

const readCall = Schema.decodeUnknownEffect(Schema.toCodecJson(Endpoint.Call))

const call = { method: "GET", parameters: [["a", "1"]], proofs: {} } as const

describe("a call that travels", () => {
  it.effect.each(["GET", "POST", "PUT", "DELETE"] as const)(
    "may be a %s",
    Effect.fn(function* (method) {
      const arrived = yield* readCall({ ...call, method })

      assert.deepStrictEqual(arrived, { ...call, method })
    }),
  )

  it.effect.each([
    { ...call, method: "PATCH" },
    { ...call, parameters: [["a"]] },
    { ...call, parameters: [["a", 1]] },
    { ...call, proofs: { a: 1 } },
    { ...call, session: "short" },
    { method: "GET" },
  ])(
    "is none as %o",
    Effect.fn(function* (given) {
      assert.isFalse(yield* Effect.isSuccess(readCall(given)))
    }),
  )
})
