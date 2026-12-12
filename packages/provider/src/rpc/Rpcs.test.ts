import { assert, describe, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Redacted, Ref } from "effect"
import { RpcTest } from "effect/rpc"
import { Registrations, type Issued } from "../client-registration/Registrations.ts"
import { Reply, answer, features } from "../endpoint/Endpoint.ts"
import { InvalidClientMetadata, InvalidRedirectUri } from "../endpoint/OAuthError.ts"
import * as Features from "../feature/Features.ts"
import { Grants, GrantsUnavailable } from "../grant/Grants.ts"
import { ClientId, GrantId, SecretHash, SessionId } from "../identifier/Ids.ts"
import { KeysUnavailable, RotatingKeys } from "../rotating-keys/RotatingKeys.ts"
import { Sessions, SessionsUnavailable, type Session } from "../session/Sessions.ts"
import { Logout } from "../logout/Logout.ts"
import { RecordsError } from "../storage/Records.ts"
import { aSession, ada, callWith, grantWith } from "../testing/Samples.ts"
import * as ClientRpcs from "./ClientRpcs.ts"
import * as EndpointRpcs from "./EndpointRpcs.ts"
import * as KeyRpcs from "./KeyRpcs.ts"
import * as SessionRpcs from "./SessionRpcs.ts"

class Done extends Context.Service<
  Done,
  { readonly all: Ref.Ref<ReadonlyArray<string>>; readonly isDown: Ref.Ref<boolean> }
>()("@effect-oidc/provider/rpc/test/Done") {
  static readonly layer = Layer.effect(
    Done,
    Effect.gen(function* () {
      const all = yield* Ref.make<ReadonlyArray<string>>([])
      const isDown = yield* Ref.make(false)

      return Done.of({ all, isDown })
    }),
  )
}

const other = SessionId.make("01a22baa-1952-74b8-b6da-b73d7bbfada9")

const sessionOf = (id: SessionId): Session => ({
  id,
  token: SecretHash.make("t".repeat(43)),
  signIn: { account: ada.id, at: DateTime.makeUnsafe(0) },
  expiresAt: DateTime.makeUnsafe(1),
})

const ended = grantWith({
  id: GrantId.make("01a22baa-1952-74b8-b6da-b73d7bbfadaa"),
  status: "Revoked",
})

const key = {
  kid: "k",
  algorithm: "ES256" as const,
  activeFrom: DateTime.makeUnsafe(0),
  published: { kty: "EC" as const, crv: "P-256" as const, x: "x", y: "y" },
  wrapped: "secret",
}

const registered = {
  client: ClientId.make("known"),
  token: SecretHash.make("t".repeat(43)),
  issuedAt: DateTime.makeUnsafe(0),
  metadata: { client_name: "Known" },
}

const issuedWith = (metadata: Issued["registered"]["metadata"]): Issued => ({
  registered: { ...registered, metadata },
  token: Redacted.make("the token"),
  secret: Option.some(Redacted.make("the secret")),
})

const Behind = Layer.unwrap(
  Effect.gen(function* () {
    const { all, isDown } = yield* Done
    const note = (text: string) => Ref.update(all, (done) => [...done, text])
    const unless = <A, E>(error: E, effect: Effect.Effect<A>): Effect.Effect<A, E> =>
      Effect.flatMap(Ref.get(isDown), (down): Effect.Effect<A, E> =>
        down ? Effect.fail(error) : effect,
      )
    const noSessions = new SessionsUnavailable({ cause: "down" })
    const noGrants = new GrantsUnavailable({ cause: "down" })
    const noKeys = new KeysUnavailable({ cause: "down" })
    const noRecords = new RecordsError({ operation: "any", cause: "down" })
    const registering = (
      metadata: Parameters<Registrations["Service"]["register"]>[0] | undefined,
    ) => {
      if (metadata === undefined) return Effect.die("no metadata")

      return Ref.get(isDown)
    }

    const registerWith = Effect.fnUntraced(function* (
      metadata: Parameters<Registrations["Service"]["register"]>[0],
    ) {
      const down = yield* registering(metadata)
      if (down) return yield* noRecords
      const text = JSON.stringify(metadata)
      if (text.includes("badly")) return yield* new InvalidClientMetadata({ description: "bad" })
      if (text.includes("nowhere")) return yield* new InvalidRedirectUri({ description: "where?" })

      return issuedWith({ given: text })
    })

    return Layer.mergeAll(
      Layer.mock(Sessions, {
        ofAccount: () =>
          unless(noSessions, Effect.succeed([sessionOf(aSession), sessionOf(other)])),
      }),
      Layer.mock(Logout, {
        end: ({ id }) => unless(noSessions, Effect.as(note(`ended ${id}`), [])),
        endAccount: (id) => unless(noSessions, Effect.as(note(`ended all of ${id}`), [])),
      }),
      Layer.mock(Grants, {
        ofAccount: () => unless(noGrants, Effect.succeed([grantWith(), ended])),
        revoke: (id) => unless(noGrants, note(`revoked ${id}`)),
      }),
      Layer.mock(RotatingKeys, {
        all: unless(noKeys, Effect.succeed([key])),
        rotate: (algorithm) => unless(noKeys, note(`rotated ${algorithm}`)),
      }),
      Layer.mock(Registrations, {
        register: registerWith,
        find: (id) =>
          unless(
            noRecords,
            Effect.succeed(id === "known" ? Option.some(registered) : Option.none()),
          ),
        replace: (_, metadata) => registerWith(metadata),
        remove: (id) => unless(noRecords, note(`removed ${id}`)),
      }),
    )
  }),
)

const Ping = Layer.effectDiscard(
  Features.add(
    features({
      name: "ping",
      path: "/ping",
      methods: ["POST"],
      handle: ({ parameters }) =>
        Effect.succeed(
          answer(Reply.cases.Signed.make({ token: parameters.map(([name]) => name).join() })),
        ),
    }),
  ),
)

const Live = Layer.mergeAll(
  ClientRpcs.layer,
  EndpointRpcs.layer,
  KeyRpcs.layer,
  SessionRpcs.layer,
).pipe(
  Layer.provide(Behind),
  Layer.provideMerge(Done.layer),
  Layer.provide(Ping),
  Layer.provide(Features.Features.layer),
)

const done = Effect.gen(function* () {
  const { all } = yield* Done

  return yield* Ref.getAndSet(all, [])
})

const whileDown = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.flatMap(Done, ({ isDown }) =>
    Effect.acquireUseRelease(
      Ref.set(isDown, true),
      () => Effect.flip(effect),
      () => Ref.set(isDown, false),
    ),
  )

layer(Live)("endpoints over RPC", (it) => {
  it.effect("are listed and called", () =>
    Effect.gen(function* () {
      const client = yield* RpcTest.makeClient(EndpointRpcs.EndpointRpcs)
      const names = yield* client["oidc.endpoints"]()
      const called = yield* client["oidc.call"]({ endpoint: "ping", call: callWith({ a: "1" }) })
      const error = yield* Effect.flip(client["oidc.call"]({ endpoint: "none", call: callWith() }))

      assert.deepStrictEqual(names, ["ping"])
      assert.deepStrictEqual(called, answer(Reply.cases.Signed.make({ token: "a" })))
      assert.strictEqual(error._tag, "NoSuchEndpoint")
      assert.deepInclude(error, { endpoint: "none" })
    }),
  )
})

layer(Live)("sessions and grants over RPC", (it) => {
  const account = { account: ada.id }

  it.effect("are listed without what is secret or over", () =>
    Effect.gen(function* () {
      const client = yield* RpcTest.makeClient(SessionRpcs.SessionRpcs)
      const sessions = yield* client["sessions.list"](account)
      const grants = yield* client["grants.list"](account)

      assert.deepStrictEqual(
        sessions,
        [aSession, other].map((id) => ({
          id,
          signIn: sessionOf(id).signIn,
          expiresAt: sessionOf(id).expiresAt,
        })),
      )
      assert.deepStrictEqual(grants, [grantWith()])
    }),
  )

  it.effect("end one by one", () =>
    Effect.gen(function* () {
      const client = yield* RpcTest.makeClient(SessionRpcs.SessionRpcs)
      yield* client["sessions.end"]({ ...account, session: other })
      yield* client["grants.revoke"]({ grant: ended.id })

      assert.deepStrictEqual(yield* done, [`ended ${other}`, `revoked ${ended.id}`])
    }),
  )

  it.effect("end all at once", () =>
    Effect.gen(function* () {
      const client = yield* RpcTest.makeClient(SessionRpcs.SessionRpcs)
      yield* client["account.signOutEverywhere"](account)

      assert.deepStrictEqual(yield* done, [`ended all of ${account.account}`])
    }),
  )

  it.effect("are unavailable when they are, and no more is said", () =>
    Effect.gen(function* () {
      const client = yield* RpcTest.makeClient(SessionRpcs.SessionRpcs)
      const errors = yield* Effect.all([
        whileDown(client["sessions.list"](account)),
        whileDown(client["sessions.end"]({ ...account, session: other })),
        whileDown(client["grants.list"](account)),
        whileDown(client["grants.revoke"]({ grant: ended.id })),
        whileDown(client["account.signOutEverywhere"](account)),
      ])

      errors.map((error) =>
        assert.deepStrictEqual(
          Object.keys(error).filter((name) => name === "cause"),
          [],
        ),
      )
      errors.map(({ _tag }) => assert.strictEqual(_tag, "AccountStateUnavailable"))
    }),
  )
})

layer(Live)("keys over RPC", (it) => {
  it.effect("are listed without their private parts, and rotated", () =>
    Effect.gen(function* () {
      const client = yield* RpcTest.makeClient(KeyRpcs.KeyRpcs)
      const keys = yield* client["keys.list"]()
      yield* client["keys.rotate"]({ algorithm: "ES256" })

      assert.deepStrictEqual(keys, [
        { kid: "k", algorithm: "ES256", activeFrom: DateTime.makeUnsafe(0) },
      ])
      assert.deepStrictEqual(yield* done, ["rotated ES256"])
    }),
  )

  it.effect("are out of reach when they are", () =>
    Effect.gen(function* () {
      const client = yield* RpcTest.makeClient(KeyRpcs.KeyRpcs)
      const errors = yield* Effect.all([
        whileDown(client["keys.list"]()),
        whileDown(client["keys.rotate"]({ algorithm: "ES256" })),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "KeysUnreachable"))
    }),
  )
})

layer(Live)("clients over RPC", (it) => {
  const known = ClientId.make("known")

  it.effect("are registered, read, replaced and removed", () =>
    Effect.gen(function* () {
      const client = yield* RpcTest.makeClient(ClientRpcs.ClientRpcs)
      const made = yield* client["clients.register"]({ metadata: { a: 1 } })
      const read = yield* client["clients.get"]({ client: known })
      const replaced = yield* client["clients.replace"]({ client: known, metadata: { b: 2 } })
      yield* client["clients.remove"]({ client: known })

      assert.deepStrictEqual(made.metadata, { given: '{"a":1}' })
      assert.strictEqual(Redacted.value(made.registrationToken), "the token")
      assert.deepStrictEqual(Option.map(made.secret, Redacted.value), Option.some("the secret"))
      assert.deepStrictEqual(read, { client: known, metadata: { client_name: "Known" } })
      assert.deepStrictEqual(replaced.metadata, { given: '{"b":2}' })
      assert.deepStrictEqual(yield* done, ["removed known"])
    }),
  )

  describe("are refused", () => {
    it.effect("with the reason", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(ClientRpcs.ClientRpcs)
        const errors = yield* Effect.all([
          Effect.flip(client["clients.register"]({ metadata: { name: "badly" } })),
          Effect.flip(client["clients.register"]({ metadata: { at: "nowhere" } })),
          Effect.flip(client["clients.replace"]({ client: known, metadata: { name: "badly" } })),
        ])

        assert.deepStrictEqual(
          errors.map((error) => ("description" in error ? error.description : error._tag)),
          ["bad", "where?", "bad"],
        )
      }),
    )

    it.effect("when they are not there", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(ClientRpcs.ClientRpcs)
        const unknown = ClientId.make("unknown")
        const errors = yield* Effect.all([
          Effect.flip(client["clients.get"]({ client: unknown })),
          Effect.flip(client["clients.replace"]({ client: unknown, metadata: {} })),
        ])

        errors.map(({ _tag }) => assert.strictEqual(_tag, "NoSuchClient"))
      }),
    )

    it.effect("while the records are down", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(ClientRpcs.ClientRpcs)
        const errors = yield* Effect.all([
          whileDown(client["clients.register"]({ metadata: {} })),
          whileDown(client["clients.get"]({ client: known })),
          whileDown(client["clients.replace"]({ client: known, metadata: {} })),
          whileDown(client["clients.remove"]({ client: known })),
        ])

        errors.map(({ _tag }) => assert.strictEqual(_tag, "ClientsUnavailable"))
      }),
    )
  })
})
