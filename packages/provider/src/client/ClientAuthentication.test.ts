import { Authentication } from "./Client.ts"
import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Option, Redacted } from "effect"
import * as Features from "../feature/Features.ts"
import { ClientId } from "../identifier/Ids.ts"
import { Secrets } from "../storage/Secrets.ts"
import { clientWith, presentedWith, publicClient } from "../testing/Samples.ts"
import {
  AuthenticationMethods,
  ClientAuthentication,
  EITHER_SECRET,
  SecretChecks,
  UnlistedMethods,
  type Method,
} from "./ClientAuthentication.ts"
import { ClientRegistry, ClientRegistryError } from "./ClientRegistry.ts"

const secret = "s3cret:with a+b%"

const byTicket: Method = {
  claim: ({ proofs }) =>
    Option.map(Option.fromUndefinedOr(proofs["ticket"]), (ticket) => ({
      client: ticket,
      verify: (client) => Effect.succeed(client.id === "ticketed"),
    })),
}

const Registry = Layer.effect(
  ClientRegistry,
  Effect.gen(function* () {
    const secrets = yield* Secrets
    const hash = yield* secrets.hash(secret)
    const confidential = (id: string, method: string) =>
      clientWith({
        id: ClientId.make(id),
        authentication: Authentication.cases.Confidential.make({ method, secrets: [hash] }),
      })
    const known = [
      confidential("basic", "client_secret_basic"),
      confidential("post", "client_secret_post"),
      confidential("either", EITHER_SECRET),
      confidential("ticketed", "ticket"),
      publicClient(),
    ]

    return ClientRegistry.of({
      find: Effect.fnUntraced(function* (id) {
        if (id === "down") return yield* new ClientRegistryError({ cause: "down" })

        return Option.fromUndefinedOr(known.find((client) => client.id === id))
      }),
    })
  }),
)

const Extra = Layer.effectDiscard(
  Features.add([
    UnlistedMethods.entry("ticket", byTicket),
    SecretChecks.entry("old", (_, presented) =>
      Effect.succeed(Redacted.value(presented) === "the old one"),
    ),
  ]),
)

const Live = ClientAuthentication.layer.pipe(
  Layer.provideMerge(Extra),
  Layer.provideMerge(Features.Features.layer),
  Layer.provide(Registry),
  Layer.provideMerge(Secrets.layer),
  Layer.provide(BunCrypto.layer),
)

const encoded = (text: string): string => encodeURIComponent(text).replaceAll("%20", "+")

const basic = (id: string, plain: string, scheme = "Basic") =>
  presentedWith(
    {},
    { authorization: Option.some(`${scheme} ${btoa(`${encoded(id)}:${encoded(plain)}`)}`) },
  )

const raw = (credentials: string) =>
  presentedWith({}, { authorization: Option.some(`Basic ${btoa(credentials)}`) })

const post = (client_id: string, client_secret: string) =>
  presentedWith({ client_id, client_secret })

const authenticated = Effect.fnUntraced(function* (presented: ReturnType<typeof presentedWith>) {
  const authentication = yield* ClientAuthentication
  const client = yield* authentication.authenticate(presented)

  return client.id
})

const refusal = (presented: ReturnType<typeof presentedWith>) =>
  Effect.map(Effect.flip(authenticated(presented)), ({ _tag }) => _tag)

layer(Live)("a client", (it) => {
  it.effect.each([
    ["basic", basic("basic", secret)],
    ["basic", basic("basic", secret, "bAsIc")],
    ["basic", basic("basic", "the old one")],
    ["post", post("post", secret)],
    ["either", basic("either", secret)],
    ["either", post("either", secret)],
    ["native", presentedWith({ client_id: "native" })],
    ["ticketed", presentedWith({}, { proofs: { ticket: "ticketed" } })],
    [
      "basic",
      { ...basic("basic", secret), parameters: presentedWith({ client_id: "basic" }).parameters },
    ],
  ] as const)(
    "%s proves itself",
    Effect.fn(function* ([id, presented]) {
      const known = yield* authenticated(presented)

      assert.strictEqual(String(known), id)
    }),
  )

  it.effect.each([
    ["with the wrong secret", basic("basic", "wrong")],
    ["with no secret", raw("basic:")],
    ["with a secret that is not escaped", raw(`basic:${secret}`)],
    ["by a method it does not use", post("basic", secret)],
    ["by the other method it does not use", basic("post", secret)],
    ["that nobody knows", basic("nobody", secret)],
    ["whose name is no name", basic("no\nname", secret)],
    ["that only gives its name", presentedWith({ client_id: "basic" })],
    ["that is public, with a secret", post("native", secret)],
    [
      "that says it is another in the body",
      {
        ...basic("basic", secret),
        parameters: presentedWith({ client_id: "post" }).parameters,
      },
    ],
    ["that says nothing", presentedWith()],
    ["with a header of another kind", basic("basic", secret, "Bearer")],
    ["with a header without a colon", raw("basic")],
    ["with a header that is badly escaped", raw("%:secret")],
    [
      "with more before its header",
      {
        ...basic("basic", secret),
        authorization: Option.map(basic("basic", secret).authorization, (text) => `x ${text}`),
      },
    ],
    [
      "with more behind its header",
      {
        ...basic("basic", secret),
        authorization: Option.map(basic("basic", secret).authorization, (text) => `${text} x`),
      },
    ],
    [
      "with a header that is not base64",
      presentedWith({}, { authorization: Option.some("Basic =") }),
    ],
    ["with a ticket that is not its own", presentedWith({}, { proofs: { ticket: "basic" } })],
  ] as const)(
    "%s is refused",
    Effect.fn(function* ([, presented]) {
      assert.strictEqual(yield* refusal(presented), "InvalidClient")
    }),
  )

  it.effect("may prove itself only one way at a time", () =>
    Effect.gen(function* () {
      const both = { ...basic("either", secret), parameters: post("either", secret).parameters }
      const withTicket = { ...basic("basic", secret), proofs: { ticket: "ticketed" } }

      assert.strictEqual(yield* refusal(both), "InvalidRequest")
      assert.strictEqual(yield* refusal(withTicket), "InvalidRequest")
    }),
  )

  it.effect("cannot be known while the registry is down", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* refusal(basic("down", secret)), "ServerError")
    }),
  )

  it.effect("is told of the methods that are listed", () =>
    Effect.gen(function* () {
      const authentication = yield* ClientAuthentication
      const listed = yield* Features.view(AuthenticationMethods)

      assert.deepStrictEqual(yield* authentication.methods, [
        "client_secret_basic",
        "client_secret_post",
      ])
      assert.strictEqual((yield* listed.all).length, 2)
    }),
  )
})
