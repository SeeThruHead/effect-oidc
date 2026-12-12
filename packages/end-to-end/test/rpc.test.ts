import { AccountId, SessionId } from "@effect-oidc/provider/identifier/Ids"
import { Sessions } from "@effect-oidc/provider/session/Sessions"
import * as ClientRpcs from "@effect-oidc/provider/rpc/ClientRpcs"
import * as EndpointRpcs from "@effect-oidc/provider/rpc/EndpointRpcs"
import * as KeyRpcs from "@effect-oidc/provider/rpc/KeyRpcs"
import * as SessionRpcs from "@effect-oidc/provider/rpc/SessionRpcs"
import { RotatingKeys } from "@effect-oidc/provider/rotating-keys/RotatingKeys"
import { assert, describe, layer } from "@effect/vitest"
import { Duration, Effect, Layer, Option, Redacted } from "effect"
import { RpcTest } from "effect/rpc"
import { layer as siteLayer, visitor } from "../support/Browser.ts"
import * as Failing from "@effect-oidc/provider/testing/Failing"
import { authorizeUrl, bearer, codeIn, consented, signIn, tokens } from "../support/Flow.ts"
import { account, callback, issuer } from "../support/Provider.ts"

const { during } = Failing

const Keys = RotatingKeys.layer({
  algorithms: ["ES256"],
  wrappingKey: Redacted.make({ kty: "oct", k: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }),
  announceFor: Duration.hours(1),
  rotateEvery: Duration.days(30),
  keepFor: Duration.hours(2),
})

const Served = Layer.mergeAll(
  EndpointRpcs.layer,
  SessionRpcs.layer,
  ClientRpcs.layer,
  KeyRpcs.layer.pipe(Layer.provide(Keys)),
).pipe(
  Layer.provideMerge(
    Layer.unwrap(
      Effect.map(Failing.Faults, (faults) =>
        siteLayer({
          records: Failing.records.pipe(Layer.provide(Layer.succeed(Failing.Faults, faults))),
        }),
      ),
    ),
  ),
  Layer.provideMerge(Failing.Faults.layer),
)

const metadata = { redirect_uris: [callback], client_name: "From RPC" }

layer(Served)("RPC", (it) => {
  describe("endpoints", () => {
    it.effect("are listed and called with the same calls HTTP makes", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(EndpointRpcs.EndpointRpcs)
        const ada = yield* visitor
        const { access_token } = yield* tokens(ada)
        const names = yield* client["oidc.endpoints"]()
        const answer = yield* client["oidc.call"]({
          endpoint: "userinfo",
          call: {
            method: "GET",
            parameters: [],
            proofs: {},
            authorization: `Bearer ${access_token}`,
          },
        })
        const discovery = yield* client["oidc.call"]({
          endpoint: "discovery",
          call: { method: "GET", parameters: [], proofs: {} },
        })

        assert.includeMembers([...names], ["authorization", "token", "userinfo", "discovery"])
        assert.strictEqual(answer.reply._tag, "Document")
        assert.deepInclude(answer.reply, { body: { sub: "ada" } })
        assert.nestedPropertyVal(discovery.reply, "body.issuer", issuer)
      }),
    )

    it.effect("that do not exist are an error", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(EndpointRpcs.EndpointRpcs)
        const error = yield* Effect.flip(
          client["oidc.call"]({
            endpoint: "nowhere",
            call: { method: "GET", parameters: [], proofs: {} },
          }),
        )

        assert.strictEqual(error._tag, "NoSuchEndpoint")
        assert.include(error, { endpoint: "nowhere" })
      }),
    )
  })

  describe("sessions and grants", () => {
    it.effect("are listed, and one session can be ended", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(SessionRpcs.SessionRpcs)
        const phone = yield* visitor
        const laptop = yield* visitor
        yield* signIn(phone)
        yield* signIn(laptop)
        const before = yield* client["sessions.list"]({ account: account.id })
        yield* client["sessions.end"]({
          account: account.id,
          session: before[0]?.id ?? SessionId.make("01a22baa-1952-74b8-b6da-b73d7bbfada1"),
        })
        const after = yield* client["sessions.list"]({ account: account.id })

        assert.strictEqual(after.length, before.length - 1)
        assert.notProperty(before[0], "token")
      }),
    )

    it.effect("a grant can be revoked, and everything at once", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(SessionRpcs.SessionRpcs)
        const grace = yield* visitor
        const sessions = yield* Sessions
        yield* signIn(grace, {}, "grace")
        const who = { account: AccountId.make("grace") }
        const [first] = yield* client["grants.list"](who)
        if (first !== undefined) yield* client["grants.revoke"]({ grant: first.id })
        const rest = yield* client["grants.list"](who)
        yield* signIn(grace, { prompt: "login" }, "grace")
        yield* client["account.signOutEverywhere"](who)
        const grants = yield* client["grants.list"](who)
        const open = yield* sessions.ofAccount(who.account)
        const reply = yield* grace.get(authorizeUrl({ prompt: "none" }))

        assert.isDefined(first)
        assert.deepStrictEqual(rest, [])
        assert.deepStrictEqual(grants, [])
        assert.deepStrictEqual(open, [])
        assert.strictEqual(codeIn(reply), "")
      }),
    )

    it.effect("signing out everywhere ends offline tokens too", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(SessionRpcs.SessionRpcs)
        const ada = yield* visitor
        const { access_token } = yield* consented(ada)
        yield* client["account.signOutEverywhere"]({ account: account.id })
        const info = yield* ada.get("/userinfo", bearer(access_token))

        assert.strictEqual(info.status, 401)
      }),
    )

    it.effect("say so when the records are down", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(SessionRpcs.SessionRpcs)
        const error = yield* Effect.flip(
          during("tagged sessions", client["sessions.list"]({ account: account.id })),
        )

        assert.strictEqual(error._tag, "AccountStateUnavailable")
      }),
    )
  })

  describe("clients", () => {
    it.effect("are registered, read, replaced and removed", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(ClientRpcs.ClientRpcs)
        const made = yield* client["clients.register"]({ metadata })
        const read = yield* client["clients.get"]({ client: made.client })
        const replaced = yield* client["clients.replace"]({
          client: made.client,
          metadata: { ...metadata, client_name: "Renamed" },
        })
        yield* client["clients.remove"]({ client: made.client })
        const gone = yield* Effect.flip(client["clients.get"]({ client: made.client }))

        assert.isTrue(Option.isSome(made.secret))
        assert.deepStrictEqual(read.metadata, metadata)
        assert.deepInclude(replaced.metadata, { client_name: "Renamed" })
        assert.notStrictEqual(
          Redacted.value(made.registrationToken),
          Redacted.value(replaced.registrationToken),
        )
        assert.strictEqual(gone._tag, "NoSuchClient")
      }),
    )

    it.effect("that are wrong are refused, and failures are named", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(ClientRpcs.ClientRpcs)
        const made = yield* client["clients.register"]({ metadata })
        const errors = yield* Effect.all([
          Effect.flip(client["clients.register"]({ metadata: {} })),
          Effect.flip(client["clients.register"]({ metadata: { ...metadata, logo_uri: "x" } })),
          Effect.flip(during("insert clients", client["clients.register"]({ metadata }))),
          Effect.flip(during("find registrations", client["clients.get"]({ client: made.client }))),
          Effect.flip(during("remove clients", client["clients.remove"]({ client: made.client }))),
          Effect.flip(client["clients.replace"]({ client: made.client, metadata: {} })),
        ])

        assert.deepStrictEqual(
          errors.map(({ _tag }) => _tag),
          [
            "ClientRefused",
            "ClientRefused",
            "ClientsUnavailable",
            "ClientsUnavailable",
            "ClientsUnavailable",
            "ClientRefused",
          ],
        )
      }),
    )
  })

  describe("keys", () => {
    it.effect("are listed without their private part, and rotated", () =>
      Effect.gen(function* () {
        const client = yield* RpcTest.makeClient(KeyRpcs.KeyRpcs)
        const before = yield* client["keys.list"]()
        yield* client["keys.rotate"]({ algorithm: "ES256" })
        const after = yield* client["keys.list"]()
        const error = yield* Effect.flip(
          during("insert signing-keys", client["keys.rotate"]({ algorithm: "ES256" })),
        )

        assert.strictEqual(after.length, before.length + 1)
        assert.notProperty(after[0], "wrapped")
        assert.strictEqual(error._tag, "KeysUnreachable")
      }),
    )
  })
})
