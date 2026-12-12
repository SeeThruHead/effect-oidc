import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import { AccessDenied, InvalidRequest, InvalidRequestUri } from "../endpoint/OAuthError.ts"
import { Reply } from "../endpoint/Endpoint.ts"
import * as Features from "../feature/Features.ts"
import { Grants } from "../grant/Grants.ts"
import {
  AccountId,
  BrowserToken,
  ClientId,
  CodeChallenge,
  SecretHash,
  Subject,
} from "../identifier/Ids.ts"
import { Consents } from "../interaction/Consents.ts"
import { Interaction, Question, nothingPerformed } from "../interaction/Interaction.ts"
import type { Session } from "../session/Sessions.ts"
import { Records } from "../storage/Records.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import { aSession, ada, callback, clientWith, issuer, scopesNamed } from "../testing/Samples.ts"
import {
  Authorization,
  AuthorizationChecks,
  AuthorizationCompletions,
  AuthorizationDemands,
  AuthorizationFields,
  type Attempt,
} from "./Authorization.ts"
import type { AuthorizationRequest } from "./AuthorizationRequest.ts"
import { Continuations } from "./Continuations.ts"
import { RequestExtensions, extensionEntry } from "./RequestExtensions.ts"
import { StandardModes } from "./ResponseMode.ts"
import { CodeResponse } from "./ResponseType.ts"

const Extra = Layer.effectDiscard(
  Features.add([
    AuthorizationChecks.entry("closed", ({ client, request, session }) =>
      client.id === "closed" && request.loginHint !== "open" && session.signIn.account === "ada"
        ? new AccessDenied({ description: "closed" })
        : Effect.void,
    ),
    AuthorizationDemands.entry(
      "strong",
      ({ client, session }) => client.id !== "strong" || (session.signIn.amr ?? []).includes("hwk"),
    ),
    AuthorizationDemands.entry("any", () => true),
    AuthorizationCompletions.entry("once", ({ request }) =>
      request.extensions?.["used"] === true
        ? new InvalidRequestUri({ description: "used" })
        : Effect.void,
    ),
    AuthorizationFields.entry("a", ({ client }) => Effect.succeed({ for: client.id })),
    AuthorizationFields.entry("b", ({ session }) => Effect.succeed({ sid: session.id })),
    Continuations.entry("device", {
      granted: (key, grant) =>
        Effect.succeed(
          Reply.cases.Redirect.make({ location: `/granted/${key}/${grant.scopes.join()}` }),
        ),
      refused: (key, { _tag }) =>
        Effect.succeed(Reply.cases.Redirect.make({ location: `/refused/${key}/${_tag}` })),
    }),
    extensionEntry({
      name: "amount",
      asksEveryTime: true,
      describe: () => [],
      read: () => Effect.succeedNone,
    }),
  ]),
)

const live = (options: Foundation.Options = {}) =>
  Authorization.layer.pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        CodeResponse.layer,
        StandardModes.layer,
        RequestExtensions.layer,
        Consents.layer,
        Extra,
      ).pipe(Layer.provideMerge(Grants.layer)),
    ),
    Layer.provideMerge(Foundation.layer(options)),
    Layer.provide(BunCrypto.layer),
  )

const web = ClientId.make("web")

const challenge = CodeChallenge.make("c".repeat(43))

const requestWith = (changes: Partial<AuthorizationRequest> = {}): AuthorizationRequest => ({
  client: web,
  responseType: "code",
  target: { client: web, redirectUri: callback, mode: "query", state: "s" },
  scopes: scopesNamed("openid email"),
  prompts: [],
  ...changes,
})

const sessionOf = (changes: Partial<Session["signIn"]> = {}): Session => ({
  id: aSession,
  token: SecretHash.make("t".repeat(43)),
  signIn: { account: ada.id, at: DateTime.makeUnsafe(0), ...changes },
  expiresAt: DateTime.makeUnsafe(86_400_000),
})

const browser = BrowserToken.make("b".repeat(43))

const attemptWith = (
  request: Partial<AuthorizationRequest> = {},
  changes: Partial<Attempt> = {},
): Attempt => ({
  client: clientWith(),
  request: requestWith(request),
  performed: nothingPerformed,
  browser,
  session: Option.some(sessionOf()),
  ...changes,
})

const advanced = Effect.fnUntraced(function* (
  request: Partial<AuthorizationRequest> = {},
  changes: Partial<Attempt> = {},
) {
  const authorization = yield* Authorization
  const { reply } = yield* authorization.advance(attemptWith(request, changes))

  return reply
})

const answered = Effect.fnUntraced(function* (
  request: Partial<AuthorizationRequest> = {},
  changes: Partial<Attempt> = {},
) {
  const reply = yield* advanced(request, changes)
  const location = Reply.guards.Redirect(reply) ? reply.location : "about:blank"

  return Object.fromEntries(new URL(location, issuer).searchParams)
})

const asked = Effect.fnUntraced(function* (
  request: Partial<AuthorizationRequest> = {},
  changes: Partial<Attempt> = {},
) {
  const reply = yield* advanced(request, changes)
  const table = yield* Table.makeSecret("interactions", Interaction)
  const found = Reply.guards.Interact(reply)
    ? yield* table.find(reply.interaction)
    : Option.none<Interaction>()

  return Option.getOrThrow(found)
})

const questionOf = (request: Partial<AuthorizationRequest> = {}, changes: Partial<Attempt> = {}) =>
  Effect.map(asked(request, changes), ({ question }) => question)

const done = { login: true, select: true, consent: true }

const nobody = { session: Option.none() }

const careful = clientWith({ consent: "Required" })

layer(live())("an authorization", (it) => {
  it.effect("of a person who is signed in is a code, with what features add", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const { code, ...fields } = yield* answered()
      const [grant] = yield* grants.ofAccount(ada.id)

      assert.match(code ?? "", /^[A-Za-z0-9_-]{43}$/)
      assert.deepStrictEqual(fields, { for: "web", sid: aSession, state: "s", iss: issuer })
      assert.deepInclude(grant, {
        client: web,
        signIn: sessionOf().signIn,
        session: aSession,
        until: sessionOf().expiresAt,
        scopes: scopesNamed("openid email"),
        binding: { redirectUri: callback },
      })
    }),
  )

  it.effect("is not bound to the session's end when it is to work offline", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const account = AccountId.make("offline")
      const session = sessionOf({ account })
      const scopes = scopesNamed("openid offline_access")
      yield* answered({ scopes }, { session: Option.some(session) })
      const [grant] = yield* grants.ofAccount(account)

      assert.deepStrictEqual(grant?.scopes, scopes)
      assert.notProperty(grant, "until")
    }),
  )

  it.effect("keeps on the grant what was asked with it", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const details = { nonce: "n", claims: { userinfo: { name: null } }, extensions: { x: 1 } }
      const session = sessionOf({ account: AccountId.make("bob") })
      yield* answered({ ...details, challenge }, { session: Option.some(session) })
      const [grant] = yield* grants.ofAccount(AccountId.make("bob"))

      assert.deepInclude(grant, details)
      assert.deepStrictEqual(grant?.binding, { redirectUri: callback, challenge })
    }),
  )

  it.effect("goes back the way that was asked, with no state when there was none", () =>
    Effect.gen(function* () {
      const reply = yield* advanced({
        target: { client: web, redirectUri: callback, mode: "form_post" },
      })

      assert.strictEqual(reply._tag, "AutoSubmit")
      assert.notProperty(Reply.guards.AutoSubmit(reply) ? reply.fields : {}, "state")
    }),
  )

  describe("asks to sign in", () => {
    it.effect("somebody nobody knows, and remembers the request for an hour and a day", () =>
      Effect.gen(function* () {
        const secrets = yield* Secrets
        const interaction = yield* asked({}, nobody)

        const records = yield* Records
        const early = yield* records.purge(DateTime.makeUnsafe(89_999_999))
        const late = yield* records.purge(DateTime.makeUnsafe(90_000_000))

        assert.strictEqual(early, 0)
        assert.isAtLeast(late, 1)
        assert.deepStrictEqual(interaction, {
          browser: yield* secrets.hash(browser),
          request: requestWith(),
          performed: nothingPerformed,
          question: Question.cases.Login.make({}),
          expiresAt: DateTime.makeUnsafe(3_600_000),
        })
      }),
    )

    it.effect("again when that is asked, until it was done", () =>
      Effect.gen(function* () {
        const question = yield* questionOf({ prompts: ["login"] })
        const { code } = yield* answered(
          { prompts: ["login"] },
          { performed: { ...nothingPerformed, login: true } },
        )

        assert.deepStrictEqual(question, Question.cases.Login.make({ current: ada.id }))
        assert.isString(code)
      }),
    )

    it.effect("again when the sign-in is older than the app or the request allows", () =>
      Effect.gen(function* () {
        yield* TestClock.setTime(60_000)
        const own = clientWith({ metadata: { default_max_age: 59 } })
        const tooOld = yield* Effect.all([
          questionOf({ maxAge: 59 }),
          questionOf({}, { client: own }),
          questionOf({ maxAge: 1000 }, { client: own }),
          questionOf({ maxAge: 59 }, { client: clientWith({ metadata: { default_max_age: 99 } }) }),
        ])
        const young = yield* Effect.all([
          answered({ maxAge: 60 }),
          answered({}, { client: clientWith({ metadata: { default_max_age: 60 } }) }),
          answered({}, { client: clientWith({ metadata: { default_max_age: "59" } }) }),
        ])
        yield* TestClock.setTime(0)

        tooOld.map(({ _tag }) => assert.strictEqual(_tag, "Login"))
        young.map((fields) => assert.property(fields, "code"))
      }),
    )

    it.effect("again when the sign-in is too weak, and refuses one that stays weak", () =>
      Effect.gen(function* () {
        const client = clientWith({ id: ClientId.make("strong") })
        const question = yield* questionOf({}, { client })
        const still = yield* answered(
          {},
          { client, performed: { ...nothingPerformed, login: true } },
        )
        const strong = Option.some(sessionOf({ amr: ["hwk"] }))
        const { code } = yield* answered({}, { client, session: strong })

        assert.strictEqual(question._tag, "Login")
        assert.deepInclude(still, { error: "access_denied" })
        assert.isString(code)
      }),
    )

    it.effect("somebody else when the hint is of another, and refuses one who still is", () =>
      Effect.gen(function* () {
        const subject = Subject.make("bob")
        const question = yield* questionOf({ subject })
        const still = yield* answered({ subject }, { performed: done })
        const { code } = yield* answered({ subject: Subject.make("ada") })

        assert.strictEqual(question._tag, "Login")
        assert.deepInclude(still, { error: "login_required" })
        assert.isString(code)
      }),
    )
  })

  it.effect("asks which account when that is asked, until it was done", () =>
    Effect.gen(function* () {
      const question = yield* questionOf({ prompts: ["select_account"] })
      const chosen = yield* answered(
        { prompts: ["select_account"] },
        { performed: { ...nothingPerformed, select: true } },
      )

      assert.deepStrictEqual(question, Question.cases.Account.make({ current: ada.id }))
      assert.property(chosen, "code")
    }),
  )

  describe("asks for agreement", () => {
    it.effect("that an app needs and does not have", () =>
      Effect.gen(function* () {
        const consents = yield* Consents
        const pair = { account: ada.id, client: careful.id }
        const first = yield* questionOf({}, { client: careful })
        yield* consents.grant(pair, scopesNamed("openid"))
        const more = yield* questionOf({}, { client: careful })
        yield* consents.grant(pair, scopesNamed("email"))
        const enough = yield* answered({}, { client: careful })
        yield* consents.withdraw(pair)

        assert.deepStrictEqual(first, Question.cases.Consent.make({ account: ada.id }))
        assert.deepStrictEqual(more, first)
        assert.property(enough, "code")
      }),
    )

    it.effect("every time for what must be asked every time", () =>
      Effect.gen(function* () {
        const consents = yield* Consents
        const pair = { account: ada.id, client: careful.id }
        yield* consents.grant(pair, scopesNamed("openid email"))
        const extensions = { amount: "5" }
        const question = yield* questionOf({ extensions }, { client: careful })
        const agreed = yield* answered(
          { extensions },
          { client: careful, performed: { ...nothingPerformed, consent: true } },
        )
        yield* consents.withdraw(pair)

        assert.strictEqual(question._tag, "Consent")
        assert.property(agreed, "code")
      }),
    )

    it.effect("when that is asked, even for an app that needs none", () =>
      Effect.gen(function* () {
        const question = yield* questionOf({ prompts: ["consent"] })

        assert.strictEqual(question._tag, "Consent")
      }),
    )
  })

  describe("that may ask nothing", () => {
    it.effect("is refused where it would have to", () =>
      Effect.gen(function* () {
        const prompts = ["none"] as const
        const replies = yield* Effect.all([
          answered({ prompts }, nobody),
          answered({ prompts, maxAge: -1 }),
          answered({ prompts }, { client: careful }),
          answered({ prompts }),
        ])

        assert.deepStrictEqual(
          replies.map(({ error = "none" }) => error),
          ["login_required", "login_required", "consent_required", "none"],
        )
      }),
    )
  })

  describe("is refused", () => {
    it.effect("when a check refuses it, before the person is asked to agree", () =>
      Effect.gen(function* () {
        const client = clientWith({ id: ClientId.make("closed"), consent: "Required" })
        const closed = yield* answered({}, { client })
        const open = yield* questionOf({ loginHint: "open" }, { client })

        assert.deepStrictEqual(closed, {
          error: "access_denied",
          error_description: "closed",
          state: "s",
          iss: issuer,
        })
        assert.strictEqual(open._tag, "Consent")
      }),
    )

    it.effect("when something it used cannot be used again, and opens no grant", () =>
      Effect.gen(function* () {
        const grants = yield* Grants
        const account = AccountId.make("carol")
        const session = Option.some(sessionOf({ account }))
        const refused = yield* answered({ extensions: { used: true } }, { session })

        assert.deepInclude(refused, { error: "invalid_request_uri" })
        assert.deepStrictEqual(yield* grants.ofAccount(account), [])
      }),
    )

    it.effect("when something behind it is down, and says no more", () =>
      Effect.gen(function* () {
        const replies = yield* Effect.all([
          Failing.during("insert grants", answered()),
          Failing.during("insert interactions", answered({}, nobody)),
          Failing.during("find consents", answered({}, { client: careful })),
        ])

        replies.map((fields) => assert.deepInclude(fields, { error: "server_error" }))
      }),
    )

    it.effect("when that is said, with its reason", () =>
      Effect.gen(function* () {
        const authorization = yield* Authorization
        const error = new InvalidRequest({ description: "why" })
        const { reply } = yield* authorization.deny(requestWith().target, error)

        assert.strictEqual(reply._tag, "Redirect")
        assert.include(
          Reply.guards.Redirect(reply) ? reply.location : "",
          "error=invalid_request&error_description=why&state=s",
        )
      }),
    )
  })

  describe("that something else goes on with", () => {
    const target = {
      ...requestWith().target,
      continuation: { name: "device", key: "k" },
    }

    it.effect("goes on there with its grant, and gives no code", () =>
      Effect.gen(function* () {
        const reply = yield* advanced({ target })

        assert.deepStrictEqual(
          reply,
          Reply.cases.Redirect.make({ location: "/granted/k/openid,email" }),
        )
      }),
    )

    it.effect("is refused there", () =>
      Effect.gen(function* () {
        const reply = yield* advanced({ target, prompts: ["none"] }, nobody)

        assert.deepStrictEqual(
          reply,
          Reply.cases.Redirect.make({ location: "/refused/k/LoginRequired" }),
        )
      }),
    )
  })
})

layer(live({ sharedSession: false }))("an authorization without a shared session", (it) => {
  it.effect("asks to sign in each time", () =>
    Effect.gen(function* () {
      const question = yield* questionOf()
      const signedIn = yield* answered({}, { performed: { ...nothingPerformed, login: true } })

      assert.deepStrictEqual(question, Question.cases.Login.make({}))
      assert.property(signedIn, "code")
    }),
  )
})
