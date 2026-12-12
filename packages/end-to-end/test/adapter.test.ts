import {
  AuthorizationChecks,
  AuthorizationDemands,
} from "@effect-oidc/provider/authorization/Authorization"
import * as Endpoint from "@effect-oidc/provider/endpoint/Endpoint"
import * as Features from "@effect-oidc/provider/feature/Features"
import { AccessDenied } from "@effect-oidc/provider/endpoint/OAuthError"
import { assert, layer } from "@effect/vitest"
import { DateTime, Effect, Layer } from "effect"
import { TestClock } from "effect/testing"
import { Site, visitor } from "../support/Browser.ts"
import { authorizeUrl, codeIn, signIn } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"

const extension = (name: string, answer: Endpoint.Answer): Endpoint.Endpoint => ({
  name,
  path: `/${name}`,
  methods: ["POST"],
  handle: () => Effect.succeed(answer),
})

const Extensions = Layer.effectDiscard(
  Features.add([
    ...Endpoint.features(
      extension(
        "make",
        Endpoint.answer(Endpoint.Reply.cases.Created.make({ body: { made: true } })),
      ),
    ),
    AuthorizationChecks.entry("no-grace", ({ session }) =>
      session.signIn.account === "grace"
        ? new AccessDenied({ description: "grace may not use this app" })
        : Effect.void,
    ),
    AuthorizationDemands.entry("code-for-posted", ({ client, session }) =>
      client.id === "posted" ? (session.signIn.amr ?? []).includes("otp") : true,
    ),
    AuthorizationDemands.entry("not-the-first-minute", ({ client, session }) =>
      client.id === "strict" ? DateTime.toEpochMillis(session.signIn.at) >= 60_000 : true,
    ),
    ...Endpoint.features(extension("quiet", Endpoint.answer(Endpoint.Reply.cases.Empty.make({})))),
    ...Endpoint.features(
      extension("leave", {
        reply: Endpoint.Reply.cases.Empty.make({}),
        session: Endpoint.SessionChange.cases.End.make({}),
      }),
    ),
  ]),
)

const Installed = Site.layerWith({ stateCookie: false }).pipe(
  Layer.provide(Extensions),
  Layer.provideMerge(Provider.layer()),
)

layer(Installed)("an endpoint installed by an extension", (it) => {
  it.effect("is served by the adapter", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const made = yield* ada.post("/make", {})
      const quiet = yield* ada.post("/quiet", {})

      assert.strictEqual(made.status, 201)
      assert.deepStrictEqual(made.json, { made: true })
      assert.strictEqual(quiet.status, 200)
      assert.strictEqual(quiet.body, "")
    }),
  )

  it.effect("gets no parameters from a post without a form", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.send("/quiet", { method: "POST" })

      assert.strictEqual(reply.status, 200)
    }),
  )

  it.effect("is closed to other origins unless it says so", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const token = yield* ada.post("/token", {})
      const preflight = yield* ada.send("/userinfo", { method: "OPTIONS" })
      const quiet = yield* ada.post("/quiet", {})
      const authorize = yield* ada.get("/authorize")

      assert.strictEqual(token.headers.get("access-control-allow-origin"), "*")
      assert.strictEqual(preflight.status, 204)
      assert.strictEqual(preflight.headers.get("access-control-allow-methods"), "GET, POST")
      assert.isNull(quiet.headers.get("access-control-allow-origin"))
      assert.isNull(authorize.headers.get("access-control-allow-origin"))
      assert.isNull(preflight.headers.get("access-control-allow-credentials"))
    }),
  )

  it.effect("a check an extension adds refuses some people, after they choose who they are", () =>
    Effect.gen(function* () {
      const grace = yield* visitor
      const ada = yield* visitor
      const refused = yield* signIn(grace, {}, "grace")
      const allowed = yield* signIn(ada)
      const choosing = yield* grace.get(authorizeUrl({ prompt: "select_account" }))

      assert.strictEqual(refused.location.searchParams.get("error"), "access_denied")
      assert.notStrictEqual(codeIn(allowed), "")
      assert.match(choosing.location.pathname, /^\/interaction\//)
    }),
  )

  it.effect("a demand an extension adds asks for a new sign-in, and takes nothing less", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* signIn(ada)
      const strict = {
        client_id: "strict",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        code_challenge_method: "S256",
      }
      const asked = yield* ada.get(authorizeUrl({ client_id: "posted" }))
      const silent = yield* ada.get(authorizeUrl({ client_id: "posted", prompt: "none" }))
      const weak = yield* signIn(ada, { client_id: "posted" })
      const early = yield* ada.get(authorizeUrl(strict))
      yield* TestClock.adjust("1 minute")
      const later = yield* signIn(ada, strict)

      assert.match(asked.location.pathname, /^\/interaction\//)
      assert.strictEqual(silent.location.searchParams.get("error"), "login_required")
      assert.strictEqual(weak.location.searchParams.get("error"), "access_denied")
      assert.match(early.location.pathname, /^\/interaction\//)
      assert.notStrictEqual(codeIn(later), "")
    }),
  )

  it.effect("can end the browser's session", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* signIn(ada)
      yield* ada.post("/leave", {})
      const cookies = yield* ada.cookies

      assert.notProperty(cookies, "__Host-oidc-state")
      assert.notProperty(cookies, "__Host-oidc-session")
      assert.property(cookies, "__Host-oidc-browser")
    }),
  )
})
