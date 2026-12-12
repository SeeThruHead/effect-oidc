import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { Jwt } from "effect/jose"
import { TestClock } from "effect/testing"
import { ResponseMode, ResponseModes } from "../authorization/ResponseMode.ts"
import { Reply } from "../endpoint/Endpoint.ts"
import { ClientId } from "../identifier/Ids.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import { callback, clientWith, issuer } from "../testing/Samples.ts"
import { TokenSigner } from "../token/TokenSigner.ts"
import { SignedResponses } from "./SignedResponses.ts"

const clients = [
  clientWith({ id: ClientId.make("usual") }),
  clientWith({
    id: ClientId.make("es"),
    metadata: { authorization_signed_response_alg: "ES256" },
  }),
  clientWith({
    id: ClientId.make("unable"),
    metadata: { authorization_signed_response_alg: "PS512" },
  }),
]

const Live = SignedResponses.layer.pipe(
  Layer.provide(TokenSigner.layer),
  Layer.provideMerge(Foundation.layer({ clients, algorithms: ["RS256", "ES256"] })),
  Layer.provide(BunCrypto.layer),
)

const sent = Effect.fnUntraced(function* (name: string, client: string) {
  const mode = yield* Installed.entry(ResponseModes, name)
  if (ResponseMode.$is("StandsFor")(mode)) return yield* Effect.die("it stands for another")

  return yield* mode.send(
    { client: ClientId.make(client), redirectUri: callback, mode: name },
    { code: "c", state: "s" },
  )
})

const tokenIn = (reply: Reply): string => {
  if (Reply.guards.AutoSubmit(reply)) return reply.fields["response"] ?? ""

  return Reply.guards.Redirect(reply)
    ? (new URLSearchParams(reply.location.replace(/^[^?#]*[?#]/, "")).get("response") ?? "")
    : ""
}

layer(Live)("an answer that is signed", (it) => {
  it.effect("is offered in the order of the plain ones, and last as it is usual", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* Installed.names(ResponseModes), [
        "query.jwt",
        "fragment.jwt",
        "form_post.jwt",
        "jwt",
      ])
    }),
  )

  it.effect.each([
    ["query.jwt", "Redirect", "query"],
    ["fragment.jwt", "Redirect", "fragment"],
    ["form_post.jwt", "AutoSubmit", "body"],
  ] as const)(
    "goes back by %s, whole, and is for ten minutes",
    Effect.fn(function* ([name, tag, carrier]) {
      yield* TestClock.setTime(5900)
      const mode = yield* Installed.entry(ResponseModes, name)
      const reply = yield* sent(name, "usual")
      const { claims, protectedHeader } = yield* Jwt.decodeUnverified(tokenIn(reply))

      assert.strictEqual(reply._tag, tag)
      assert.strictEqual(mode._tag, "Sends")
      assert.deepInclude(mode, { carrier })
      assert.deepInclude(protectedHeader, { alg: "RS256", typ: "JWT" })
      assert.deepStrictEqual(claims, {
        code: "c",
        state: "s",
        iss: issuer,
        aud: "usual",
        exp: 605,
      })
      yield* TestClock.setTime(0)
    }),
  )

  it.effect("is in the algorithm the app registered", () =>
    Effect.gen(function* () {
      const reply = yield* sent("query.jwt", "es")
      const { protectedHeader } = yield* Jwt.decodeUnverified(tokenIn(reply))

      assert.strictEqual(protectedHeader.alg, "ES256")
    }),
  )

  it.effect("is not sent unsigned when it cannot be signed", () =>
    Effect.gen(function* () {
      const replies = yield* Effect.all([
        sent("query.jwt", "unable"),
        sent("query.jwt", "unknown"),
        Failing.during("clients", sent("query.jwt", "usual")),
      ])

      replies.map((reply) => {
        assert.strictEqual(reply._tag, "Refused")
        assert.include(reply, { code: "server_error" })
      })
    }),
  )

  it.effect("goes the usual way when no more was said", () =>
    Effect.gen(function* () {
      const mode = yield* Installed.entry(ResponseModes, "jwt")
      const modes = ResponseMode.$is("StandsFor")(mode)
        ? [mode.mode("query"), mode.mode("fragment")]
        : []

      assert.deepStrictEqual(modes, ["query.jwt", "fragment.jwt"])
    }),
  )

  it.effect("is announced, with its algorithms", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* Installed.announced("jarm"), {
        authorization_signing_alg_values_supported: ["RS256", "ES256"],
      })
    }),
  )
})
