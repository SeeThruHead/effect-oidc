import { Reply, SessionChange } from "@effect-oidc/provider/endpoint/Endpoint"
import { GrantId, SessionId } from "@effect-oidc/provider/identifier/Ids"
import { formOf, respond } from "@effect-oidc/provider/http/HttpEndpoints"
import { HttpOptions } from "@effect-oidc/provider/http/HttpOptions"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import { render } from "@effect-oidc/provider/pages/Shell"
import { CredentialId } from "@effect-oidc/webauthn/Ids"
import { Passkeys, RegistrationAnswer, RegistrationOptions } from "@effect-oidc/passkeys/Passkeys"
import { Effect, Layer, Option, Redacted, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { SignInLog } from "../access/SignInLog.ts"
import { ApiKeyId, ApiKeyName } from "../account/ApiKeys.ts"
import { SelfService } from "../account/SelfService.ts"
import { shownOncePage } from "../admin/AdminPages.ts"
import { valueOf } from "../admin/Forms.ts"
import { Refused } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import { AuditEvent, AuditLog } from "../audit/AuditLog.ts"
import { makeWhereabouts } from "../audit/Whereabouts.ts"
import { LinkToken, OneTimeLinks } from "../links/OneTimeLinks.ts"
import { Passwords } from "../passwords/Passwords.ts"
import { Pictures } from "../users/Pictures.ts"
import { displayName, Profile, type User } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import { accountPage, linkSheet, policy } from "./ProductPages.ts"
import { makeStartOwnSession } from "./SignInSteps.ts"
import { SignedOut, Visitors } from "./Visitors.ts"

const linkPath = HttpRouter.schemaPathParams(Schema.Struct({ token: LinkToken }))

const passkeyPath = HttpRouter.schemaPathParams(Schema.Struct({ id: CredentialId }))

const sessionPath = HttpRouter.schemaPathParams(Schema.Struct({ id: SessionId }))

const grantPath = HttpRouter.schemaPathParams(Schema.Struct({ grant: GrantId }))

const keyPath = HttpRouter.schemaPathParams(Schema.Struct({ id: ApiKeyId }))

const decodeKeyName = Schema.decodeEffect(ApiKeyName)

const KEY_DAYS = 365

const decodeAnswer = Schema.decodeUnknownEffect(Schema.fromJsonString(RegistrationAnswer))

const decodeNames = Schema.decodeUnknownEffect(
  Schema.Struct({ firstName: Profile.fields.firstName, lastName: Profile.fields.lastName }),
)

const NOT_ADDED = "That passkey could not be added. Try again."

const back = HttpServerResponse.redirect("/account", { status: 303 })

const toSignIn = HttpServerResponse.redirect("/sign-in", { status: 303 })

const USED_LINK = ["otp"]

const SHOWN_EVENTS = 25

const posted = Effect.flatMap(HttpServerRequest.HttpServerRequest, formOf)

const secret = { redactedParams: ["token"] }

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const {
      appName,
      branding: { theme },
    } = yield* Settings
    const auditLog = yield* AuditLog
    const links = yield* OneTimeLinks
    const options = yield* HttpOptions
    const pages = yield* Pages
    const passkeys = yield* Passkeys
    const passwords = yield* Passwords
    const pictures = yield* Pictures
    const self = yield* SelfService
    const signInLog = yield* SignInLog
    const startOwnSession = yield* makeStartOwnSession
    const users = yield* Users
    const visitors = yield* Visitors
    const whereaboutsOf = yield* makeWhereabouts
    const route = Problems.shown(pages)

    const signedIn = Effect.flatMap(HttpServerRequest.HttpServerRequest, visitors.signedIn)

    const me = Effect.map(signedIn, ({ user }) => user)

    const recentMe = Effect.flatMap(
      HttpServerRequest.HttpServerRequest,
      visitors.recentlySignedIn,
    ).pipe(Effect.map(({ user }) => user))

    const seen = Effect.map(HttpServerRequest.HttpServerRequest, visitors.seen)

    const change = <E extends { readonly _tag: string; readonly message: string }, R>(
      path: HttpRouter.PathInput,
      handler: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>,
      hidden: { readonly redactedParams?: ReadonlyArray<string> } = {},
    ) => router.add("POST", path, route(Effect.andThen(visitors.fromOurPages, handler)), hidden)

    const showLink = Effect.gen(function* () {
      const { token } = yield* linkPath

      return Problems.html(render(theme)(linkSheet(`/link/${token}`, appName)), 200)
    })

    const useLink = Effect.gen(function* () {
      const { token } = yield* linkPath
      const { account, asOf, purpose } = yield* links.use(token)
      const user = yield* users.find(account)
      const enabled = Option.filter(user, ({ disabled }) => !disabled)
      if (Option.isNone(enabled)) return yield* new SignedOut()

      const from = yield* seen
      yield* signInLog.record(AuditEvent.cases.LinkUsed.make({ purpose }), account, from)

      return yield* startOwnSession({ account, amr: USED_LINK, asOf })
    })

    const account = Effect.fnUntraced(function* (problem: string | undefined, status: number) {
      const { session, user } = yield* signedIn
      const own = yield* Effect.all({
        passkeys: self.passkeys(user),
        sessions: self.sessions({ user, session: Option.some(session.id) }),
        keys: self.keys(user),
        apps: self.apps(user),
        launchable: self.launchable(user),
        audit: self.audit(user),
        password: passwords.status(user.id),
        picture: pictures.addressFor(user.id),
      })
      const audit = own.audit.slice(0, SHOWN_EVENTS)
      const page = accountPage({
        ...own,
        audit,
        whereabouts: whereaboutsOf(audit),
        password: passwords.isOn ? own.password : undefined,
        frame: { appName, theme, isAdmin: user.admin, current: "/account" },
        user,
        problem,
      })

      return Problems.html(page, status, policy)
    })

    const showAccount = Effect.catchTag(account(undefined, 200), "SignedOut", () =>
      Effect.succeed(toSignIn),
    )

    const startPasskey = Effect.gen(function* () {
      const user = yield* me
      const started = yield* passkeys.startRegistration({
        account: user.id,
        username: user.username,
        displayName: displayName(user),
      })

      return yield* HttpServerResponse.schemaJson(RegistrationOptions)(started)
    })

    const register = Effect.fnUntraced(function* (user: User, text: string) {
      const answer = yield* decodeAnswer(text)

      return yield* passkeys.register(user.id, answer)
    })

    const addPasskey = Effect.gen(function* () {
      const user = yield* recentMe
      const fields = yield* posted
      const added = yield* register(user, valueOf(fields, "answer")).pipe(
        Effect.asSome,
        Effect.catchTag(["CeremonyRefused", "SchemaError"], () => Effect.succeedNone),
      )
      if (Option.isNone(added)) return yield* account(NOT_ADDED, 400)

      const { name } = added.value
      const from = yield* seen
      yield* auditLog.append(AuditEvent.cases.PasskeyAdded.make({ name }), user.id, from)

      return back
    })

    const removePasskey = Effect.gen(function* () {
      const { session, user } = yield* signedIn
      const { id } = yield* passkeyPath
      const from = yield* seen
      yield* self.removePasskey({ user, session: Option.some(session.id) }, id, from)

      return back
    })

    const saveNames = Effect.gen(function* () {
      const user = yield* me
      const fields = yield* posted
      const names = yield* decodeNames({
        firstName: valueOf(fields, "firstName").trim(),
        lastName: valueOf(fields, "lastName").trim(),
      })
      yield* self.rename(user, names)

      return back
    })

    const endSession = Effect.gen(function* () {
      const user = yield* me
      const { id } = yield* sessionPath
      yield* self.endSession(user, id)

      return back
    })

    const revokeApp = Effect.gen(function* () {
      const user = yield* me
      const { grant } = yield* grantPath
      yield* self.revokeApp(user, grant)

      return back
    })

    const makeKey = Effect.gen(function* () {
      const user = yield* recentMe
      const fields = yield* posted
      const from = yield* seen
      const name = yield* Effect.mapError(
        decodeKeyName(valueOf(fields, "name").trim()),
        () => new Refused({ reason: "a key needs a name of up to 64 characters" }),
      )
      const key = yield* self.createKey(user, { name, days: KEY_DAYS }, from)

      return Problems.html(
        shownOncePage(
          { appName, theme, isAdmin: user.admin, current: "/account" },
          {
            title: `API key ${name}`,
            explanation: "Copy it now. It is not shown again, and it can do whatever you can.",
            value: Redacted.value(key),
            back: "/account",
          },
        ),
        200,
      )
    })

    const removeKey = Effect.gen(function* () {
      const user = yield* me
      const { id } = yield* keyPath
      const from = yield* seen
      yield* self.removeKey(user, id, from)

      return back
    })

    const signOutEverywhere = Effect.gen(function* () {
      const user = yield* me
      const from = yield* seen
      const frames = yield* self.signOutEverywhere(user, from)

      return respond(
        {
          reply: Reply.cases.LoggedOut.make({ frames }),
          session: SessionChange.cases.End.make({}),
        },
        options,
      )
    })

    yield* router.add("GET", "/link/:token", route(showLink), secret)
    yield* change("/link/:token", useLink, secret)
    yield* router.add("GET", "/account", route(showAccount))
    yield* change("/account/names", saveNames)
    yield* change("/account/passkeys/options", startPasskey)
    yield* change("/account/passkeys", addPasskey)
    yield* change("/account/passkeys/:id/remove", removePasskey)
    yield* change("/account/sessions/:id/end", endSession)
    yield* change("/account/apps/:grant/revoke", revokeApp)
    yield* change("/account/keys", makeKey)
    yield* change("/account/keys/:id/remove", removeKey)
    yield* change("/account/sign-out-everywhere", signOutEverywhere)
  }),
)
