import { formOf } from "@effect-oidc/provider/http/HttpEndpoints"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import { Effect, Layer, Option, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { SignOut } from "../access/SignOut.ts"
import { SelfService } from "../account/SelfService.ts"
import { valueOf } from "../admin/Forms.ts"
import { NotAllowed, Refused } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import { AuditEvent, AuditLog } from "../audit/AuditLog.ts"
import { NewPassword, Passwords, type Enrolment } from "../passwords/Passwords.ts"
import type { User } from "../users/User.ts"
import type { Frame } from "./Layout.ts"
import { codePage, recoveryPage } from "./ProductPages.ts"
import { Visitors, type SignedIn } from "./Visitors.ts"

const decodePassword = Schema.decodeEffect(NewPassword)

const back = HttpServerResponse.redirect("/account", { status: 303 })

const posted = Effect.flatMap(HttpServerRequest.HttpServerRequest, formOf)

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const {
      appName,
      branding: { theme },
    } = yield* Settings
    const audit = yield* AuditLog
    const pages = yield* Pages
    const passwords = yield* Passwords
    const self = yield* SelfService
    const signOuts = yield* SignOut
    const visitors = yield* Visitors
    const route = Problems.shown(pages)

    const me = Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      yield* visitors.fromOurPages
      if (!passwords.isOn) return yield* new NotAllowed()

      return yield* visitors.recentlySignedIn(request)
    })

    const changed = Effect.fnUntraced(function* (event: AuditEvent, { session, user }: SignedIn) {
      yield* signOuts.changedCredentials(user.id, Option.some(session.id))
      yield* record(event, user)
    })

    const record = Effect.fnUntraced(function* (event: AuditEvent, user: User) {
      const request = yield* HttpServerRequest.HttpServerRequest

      yield* audit.append(event, user.id, visitors.seen(request))
    })

    const frame = (user: User): Frame => ({
      appName,
      theme,
      isAdmin: user.admin,
      current: "/account",
    })

    const setPassword = Effect.gen(function* () {
      const person = yield* me
      const { user } = person
      const fields = yield* posted
      const password = yield* Effect.mapError(
        decodePassword(valueOf(fields, "password")),
        () => new Refused({ reason: "a password has 12 to 256 characters" }),
      )
      yield* passwords.set(user.id, password)
      yield* changed(AuditEvent.cases.PasswordSet.make({}), person)

      return back
    })

    const removePassword = Effect.gen(function* () {
      const person = yield* me
      const { user } = person
      const own = yield* self.passkeys(user)
      if (own.length === 0)
        return yield* new Refused({ reason: "add a passkey before removing your password" })

      yield* passwords.remove(user.id)
      yield* changed(AuditEvent.cases.PasswordRemoved.make({}), person)

      return back
    })

    const showCode = (user: User, enrolment: Enrolment, problem: string | undefined) =>
      Problems.html(
        codePage({ frame: frame(user), enrolment, problem }),
        problem === undefined ? 200 : 400,
      )

    const startCode = Effect.gen(function* () {
      const { user } = yield* me
      const status = yield* passwords.status(user.id)
      if (!status.isSet) return yield* new Refused({ reason: "set a password first" })

      const enrolment = yield* passwords.startCode(user)

      return showCode(user, enrolment, undefined)
    })

    const confirmCode = Effect.gen(function* () {
      const person = yield* me
      const { user } = person
      const fields = yield* posted
      const codes = yield* passwords.confirmCode(user.id, valueOf(fields, "code"))
      if (Option.isNone(codes)) {
        const enrolment = yield* passwords.startCode(user)

        return showCode(user, enrolment, "That code did not match. Scan or type the new key.")
      }
      yield* changed(AuditEvent.cases.CodeSet.make({}), person)

      return Problems.html(recoveryPage(frame(user), codes.value), 200)
    })

    const removeCode = Effect.gen(function* () {
      const person = yield* me
      yield* passwords.removeCode(person.user.id)
      yield* changed(AuditEvent.cases.CodeRemoved.make({}), person)

      return back
    })

    yield* router.add("POST", "/account/password", route(setPassword))
    yield* router.add("POST", "/account/password/remove", route(removePassword))
    yield* router.add("POST", "/account/code/start", route(startCode))
    yield* router.add("POST", "/account/code", route(confirmCode))
    yield* router.add("POST", "/account/code/remove", route(removeCode))
  }),
)
