import type { AccountId, ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Passkeys } from "@effect-oidc/passkeys/Passkeys"
import { Context, Duration, Effect, Layer, Option, Redacted, type Schema } from "effect"
import { SignOut } from "../access/SignOut.ts"
import { ApiKeys } from "../account/ApiKeys.ts"
import { answering } from "../api/Answering.ts"
import { Refused, type Unavailable } from "../api/Contract.ts"
import { Apis, type Api, type ApiDetails, type ApiId } from "../apis/Apis.ts"
import { Settings } from "../app/Settings.ts"
import { AuditEvent, AuditLog, fromInside } from "../audit/AuditLog.ts"
import {
  Clients,
  type ClientError,
  type ClientSettings,
  type ClientView,
  type NewSecret,
} from "../clients/Clients.ts"
import { Groups, type Group, type GroupName } from "../groups/Groups.ts"
import { OneTimeLinks } from "../links/OneTimeLinks.ts"
import { LinkMail } from "../mail/LinkMail.ts"
import { Passwords } from "../passwords/Passwords.ts"
import { claimsOf } from "../users/Accounts.ts"
import { Pictures } from "../users/Pictures.ts"
import type { GroupId, Profile, User } from "../users/User.ts"
import { NoSuchUser, Users } from "../users/Users.ts"

const INVITE_LIFETIME = Duration.days(2)

type Done<A> = Effect.Effect<A, Refused | Unavailable>

export class Administration extends Context.Service<
  Administration,
  {
    readonly person: (id: AccountId) => Done<User>
    readonly createPerson: (by: AccountId, profile: Profile) => Done<User>
    readonly updatePerson: (by: AccountId, id: AccountId, profile: Profile) => Done<User>
    readonly removePerson: (by: AccountId, id: AccountId) => Done<void>
    readonly invite: (id: AccountId) => Done<Redacted.Redacted>
    readonly mailInvite: (id: AccountId) => Done<void>
    readonly signOut: (id: AccountId) => Done<void>
    readonly previewClaims: (id: AccountId) => Done<Schema.JsonObject>
    readonly createGroup: (by: AccountId, name: GroupName, claims: Schema.JsonObject) => Done<Group>
    readonly updateGroup: (by: AccountId, group: Group) => Done<void>
    readonly removeGroup: (by: AccountId, id: GroupId) => Done<void>
    readonly createApi: (by: AccountId, details: ApiDetails) => Done<Api>
    readonly updateApi: (by: AccountId, api: Api) => Done<void>
    readonly removeApi: (by: AccountId, id: ApiId) => Done<void>
    readonly createClient: (by: AccountId, settings: ClientSettings) => Done<NewSecret>
    readonly updateClient: (
      by: AccountId,
      id: ClientId,
      settings: ClientSettings,
    ) => Done<ClientView>
    readonly newSecret: (by: AccountId, id: ClientId) => Done<NewSecret>
    readonly dropOldSecrets: (by: AccountId, id: ClientId) => Done<ClientView>
    readonly removeClient: (by: AccountId, id: ClientId) => Done<void>
  }
>()("@effect-oidc/product/Administration") {
  static readonly layer = Layer.effect(
    Administration,
    Effect.gen(function* () {
      const { issuer } = yield* Settings
      const apiKeys = yield* ApiKeys
      const apis = yield* Apis
      const audit = yield* AuditLog
      const clients = yield* Clients
      const groups = yield* Groups
      const linkMail = yield* LinkMail
      const links = yield* OneTimeLinks
      const passkeys = yield* Passkeys
      const passwords = yield* Passwords
      const pictures = yield* Pictures
      const signOuts = yield* SignOut
      const users = yield* Users

      const record = (event: AuditEvent, account: AccountId) =>
        audit.append(event, account, fromInside)

      const existing = Effect.fnUntraced(function* (id: AccountId) {
        const found = yield* users.find(id)
        if (Option.isNone(found)) return yield* new NoSuchUser()

        return found.value
      })

      const keepsAnAdmin = Effect.fnUntraced(function* (leaving: AccountId) {
        const everyone = yield* users.list
        const others = everyone.filter(
          ({ admin, disabled, id }) => admin && !disabled && id !== leaving,
        )
        if (others.length === 0)
          return yield* new Refused({ reason: "somebody has to stay an admin" })
      })

      const createPerson = Effect.fn("Administration.createPerson")(function* (
        by: AccountId,
        profile: Profile,
      ) {
        const user = yield* users.create(profile)
        yield* record(AuditEvent.cases.AccountChanged.make({ by }), user.id)

        return user
      }, answering)

      const updatePerson = Effect.fn("Administration.updatePerson")(function* (
        by: AccountId,
        id: AccountId,
        profile: Profile,
      ) {
        if (!profile.admin || profile.disabled) yield* keepsAnAdmin(id)
        const user = yield* users.update(id, profile)
        yield* profile.disabled ? signOuts.disabled(id) : signOuts.fromLostApps(user)
        yield* record(AuditEvent.cases.AccountChanged.make({ by }), id)

        return user
      }, answering)

      const removePerson = Effect.fn("Administration.removePerson")(function* (
        by: AccountId,
        id: AccountId,
      ) {
        yield* keepsAnAdmin(id)
        yield* signOuts.everywhere(id)
        const own = yield* passkeys.ofAccount(id)
        yield* Effect.forEach(own, (passkey) => passkeys.remove(id, passkey.id), { discard: true })
        yield* apiKeys.removeAll(id)
        yield* passwords.remove(id)
        yield* pictures.remove(id)
        yield* users.remove(id)
        yield* record(AuditEvent.cases.AccountChanged.make({ by }), id)
      }, answering)

      const invite = Effect.fn("Administration.invite")(function* (id: AccountId) {
        const user = yield* existing(id)
        const token = yield* links.make(user.id, "invite", INVITE_LIFETIME)
        yield* record(AuditEvent.cases.LinkMade.make({ purpose: "invite" }), user.id)

        return Redacted.make(`${issuer}/link/${token}`)
      }, answering)

      const mailInvite = Effect.fn("Administration.mailInvite")(function* (id: AccountId) {
        const user = yield* existing(id)
        if (!linkMail.isOn) return yield* new Refused({ reason: "mail is not set up here" })
        if (user.email === undefined)
          return yield* new Refused({ reason: "this person has no email address" })

        yield* linkMail.request({ account: id, purpose: "invite" })
      }, answering)

      const signOut = Effect.fn("Administration.signOut")(function* (id: AccountId) {
        yield* signOuts.everywhere(id)
        yield* record(AuditEvent.cases.SignedOutEverywhere.make({}), id)
      }, answering)

      const previewClaims = Effect.fn("Administration.previewClaims")(function* (id: AccountId) {
        const user = yield* existing(id)
        const own = yield* groups.among(user.groups)

        const picture = yield* pictures.addressFor(id)

        return claimsOf(user, own, picture)
      }, answering)

      const recordGroup = (by: AccountId, group: GroupId) =>
        record(AuditEvent.cases.GroupChanged.make({ group }), by)

      const createGroup = Effect.fn("Administration.createGroup")(function* (
        by: AccountId,
        name: GroupName,
        claims: Schema.JsonObject,
      ) {
        const group = yield* groups.create(name, claims)
        yield* recordGroup(by, group.id)

        return group
      }, answering)

      const updateGroup = Effect.fn("Administration.updateGroup")(function* (
        by: AccountId,
        group: Group,
      ) {
        yield* groups.update(group)
        yield* recordGroup(by, group.id)
      }, answering)

      const removeGroup = Effect.fn("Administration.removeGroup")(function* (
        by: AccountId,
        id: GroupId,
      ) {
        yield* groups.remove(id)
        const everyone = yield* users.list
        const members = everyone.filter((user) => user.groups.includes(id))
        yield* Effect.forEach(
          members,
          (user) =>
            users.update(user.id, { ...user, groups: user.groups.filter((each) => each !== id) }),
          { discard: true },
        )
        yield* signOuts.everyoneFromLostApps
        yield* recordGroup(by, id)
      }, answering)

      const changeApi = <A, E extends { readonly _tag: string }>(
        by: AccountId,
        api: ApiId,
        change: Effect.Effect<A, E>,
      ) => answering(Effect.tap(change, record(AuditEvent.cases.ApiChanged.make({ api }), by)))

      const createApi = Effect.fn("Administration.createApi")(function* (
        by: AccountId,
        details: ApiDetails,
      ) {
        const api = yield* apis.create(details)
        yield* record(AuditEvent.cases.ApiChanged.make({ api: api.id }), by)

        return api
      }, answering)

      const changeClient = <A>(
        by: AccountId,
        client: ClientId,
        change: Effect.Effect<A, ClientError>,
      ) => answering(Effect.tap(change, record(AuditEvent.cases.AppChanged.make({ client }), by)))

      const createClient = Effect.fn("Administration.createClient")(function* (
        by: AccountId,
        settings: ClientSettings,
      ) {
        const made = yield* clients.create(settings)
        yield* record(AuditEvent.cases.AppChanged.make({ client: made.view.id }), by)

        return made
      }, answering)

      return Administration.of({
        person: (id) => answering(existing(id)),
        createPerson,
        updatePerson,
        removePerson,
        invite,
        mailInvite,
        signOut,
        previewClaims,
        createGroup,
        updateGroup,
        removeGroup,
        createApi,
        updateApi: (by, api) => changeApi(by, api.id, apis.update(api)),
        removeApi: (by, id) => changeApi(by, id, apis.remove(id)),
        createClient,
        updateClient: (by, id, settings) =>
          Effect.tap(
            changeClient(by, id, clients.update(id, settings)),
            answering(signOuts.everyoneFromLostApps),
          ),
        newSecret: (by, id) => changeClient(by, id, clients.newSecret(id)),
        dropOldSecrets: (by, id) => changeClient(by, id, clients.dropOldSecrets(id)),
        removeClient: (by, id) => changeClient(by, id, clients.remove(id)),
      })
    }),
  )
}
