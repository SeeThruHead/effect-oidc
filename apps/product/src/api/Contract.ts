import { AccountId, ClientId, GrantId, SessionId } from "@effect-oidc/provider/identifier/Ids"
import { CredentialId } from "@effect-oidc/webauthn/Ids"
import { Context, Schema, type Option } from "effect"
import { Rpc, RpcGroup, RpcMiddleware } from "effect/rpc"
import { ApiKeyId, ApiKeyName } from "../account/ApiKeys.ts"
import { Api, ApiDetails, ApiId } from "../apis/Apis.ts"
import { AuditEntry } from "../audit/AuditLog.ts"
import { ClientSettings, ClientView } from "../clients/Clients.ts"
import { Group, GroupName } from "../groups/Groups.ts"
import { GroupId, Profile, User } from "../users/User.ts"

export class NotSignedIn extends Schema.TaggedError<
  NotSignedIn,
  { readonly brand: unique symbol }
>()("NotSignedIn", {}) {}

export class NotAllowed extends Schema.TaggedError<NotAllowed, { readonly brand: unique symbol }>()(
  "NotAllowed",
  {},
) {
  override get message() {
    return "you may not do this from here"
  }

  get problemPage() {
    return { code: "not_allowed", status: 403 }
  }
}

export class Refused extends Schema.TaggedError<Refused, { readonly brand: unique symbol }>()(
  "Refused",
  { reason: Schema.String },
) {
  override get message() {
    return this.reason
  }

  get problemPage() {
    return { code: "refused", status: 400 }
  }
}

export class Unavailable extends Schema.TaggedError<
  Unavailable,
  { readonly brand: unique symbol }
>()("Unavailable", {}) {}

export class CurrentPerson extends Context.Service<
  CurrentPerson,
  { readonly user: User; readonly session: Option.Option<SessionId> }
>()("@effect-oidc/product/CurrentPerson") {}

export class SignedInOnly extends RpcMiddleware.Service<
  SignedInOnly,
  { provides: CurrentPerson }
>()("@effect-oidc/product/SignedInOnly", {
  error: Schema.Union([NotSignedIn, NotAllowed, Unavailable]),
}) {}

export class AdminsOnly extends RpcMiddleware.Service<AdminsOnly, { provides: CurrentPerson }>()(
  "@effect-oidc/product/AdminsOnly",
  {
    error: Schema.Union([NotSignedIn, NotAllowed, Unavailable]),
  },
) {}

const error = Schema.Union([Refused, Unavailable])

export const PasskeyView = Schema.Struct({
  id: CredentialId,
  name: Schema.String,
  createdAt: Schema.DateTimeUtc,
  lastUsedAt: Schema.optionalKey(Schema.DateTimeUtc),
  backedUp: Schema.Boolean,
})

export const SessionView = Schema.Struct({
  id: SessionId,
  signedInAt: Schema.DateTimeUtc,
  expiresAt: Schema.DateTimeUtc,
  isThisOne: Schema.Boolean,
})

export const AppView = Schema.Struct({
  grant: GrantId,
  client: ClientId,
  name: Schema.String,
  since: Schema.DateTimeUtc,
})

export const ApiKeyView = Schema.Struct({
  id: ApiKeyId,
  name: ApiKeyName,
  createdAt: Schema.DateTimeUtc,
  expiresAt: Schema.optionalKey(Schema.DateTimeUtc),
})

export const KeyDays = Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 3650 }))

export const NewClient = Schema.Struct({
  client: ClientView,
  secret: Schema.Option(Schema.Redacted(Schema.String)),
})

export class AccountRpcs extends RpcGroup.make(
  Rpc.make("me.get", { success: User, error }),
  Rpc.make("me.rename", {
    payload: { firstName: Profile.fields.firstName, lastName: Profile.fields.lastName },
    success: User,
    error,
  }),
  Rpc.make("me.passkeys", { success: Schema.Array(PasskeyView), error }),
  Rpc.make("me.renamePasskey", {
    payload: { id: CredentialId, name: Schema.NonEmptyString.check(Schema.isMaxLength(64)) },
    error,
  }),
  Rpc.make("me.removePasskey", { payload: { id: CredentialId }, error }),
  Rpc.make("me.sessions", { success: Schema.Array(SessionView), error }),
  Rpc.make("me.endSession", { payload: { id: SessionId }, error }),
  Rpc.make("me.apps", { success: Schema.Array(AppView), error }),
  Rpc.make("me.revokeApp", { payload: { grant: GrantId }, error }),
  Rpc.make("me.keys", { success: Schema.Array(ApiKeyView), error }),
  Rpc.make("me.createKey", {
    payload: { name: ApiKeyName, days: Schema.optionalKey(KeyDays) },
    success: Schema.Redacted(Schema.String),
    error,
  }),
  Rpc.make("me.removeKey", { payload: { id: ApiKeyId }, error }),
  Rpc.make("me.audit", { success: Schema.Array(AuditEntry), error }),
).middleware(SignedInOnly) {}

export class AdminRpcs extends RpcGroup.make(
  Rpc.make("users.list", { success: Schema.Array(User), error }),
  Rpc.make("users.create", { payload: { profile: Profile }, success: User, error }),
  Rpc.make("users.update", { payload: { id: AccountId, profile: Profile }, success: User, error }),
  Rpc.make("users.remove", { payload: { id: AccountId }, error }),
  Rpc.make("users.link", {
    payload: { id: AccountId },
    success: Schema.Redacted(Schema.String),
    error,
  }),
  Rpc.make("users.signOut", { payload: { id: AccountId }, error }),
  Rpc.make("users.previewClaims", {
    payload: { id: AccountId },
    success: Schema.JsonObject,
    error,
  }),
  Rpc.make("groups.list", { success: Schema.Array(Group), error }),
  Rpc.make("groups.create", {
    payload: { name: GroupName, claims: Schema.JsonObject },
    success: Group,
    error,
  }),
  Rpc.make("groups.update", { payload: { group: Group }, error }),
  Rpc.make("groups.remove", { payload: { id: GroupId }, error }),
  Rpc.make("apis.list", { success: Schema.Array(Api), error }),
  Rpc.make("apis.create", { payload: { details: ApiDetails }, success: Api, error }),
  Rpc.make("apis.update", { payload: { api: Api }, error }),
  Rpc.make("apis.remove", { payload: { id: ApiId }, error }),
  Rpc.make("clients.list", { success: Schema.Array(ClientView), error }),
  Rpc.make("clients.create", {
    payload: { settings: ClientSettings },
    success: NewClient,
    error,
  }),
  Rpc.make("clients.update", {
    payload: { id: ClientId, settings: ClientSettings },
    success: ClientView,
    error,
  }),
  Rpc.make("clients.newSecret", { payload: { id: ClientId }, success: NewClient, error }),
  Rpc.make("clients.dropOldSecrets", { payload: { id: ClientId }, success: ClientView, error }),
  Rpc.make("clients.remove", { payload: { id: ClientId }, error }),
  Rpc.make("audit.list", { success: Schema.Array(AuditEntry), error }),
).middleware(AdminsOnly) {}
