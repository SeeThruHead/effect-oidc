import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Schema } from "effect"

export const Username = Schema.String.check(
  Schema.isPattern(/^[a-z0-9](?:[a-z0-9._@-]{0,62}[a-z0-9])?$/),
).pipe(Schema.brand("Username"))
export type Username = typeof Username.Type

export const Email = Schema.String.check(
  Schema.isPattern(/^[^\s@"<>]+@[^\s@"<>]+$/),
  Schema.isMaxLength(254),
).pipe(Schema.brand("Email"))
export type Email = typeof Email.Type

export const GroupId = Schema.String.check(Schema.isUUID(7)).pipe(Schema.brand("GroupId"))
export type GroupId = typeof GroupId.Type

const Name = Schema.String.check(Schema.isMaxLength(100))

export const Profile = Schema.Struct({
  username: Username,
  email: Schema.optionalKey(Email),
  emailVerified: Schema.Boolean,
  firstName: Name,
  lastName: Name,
  admin: Schema.Boolean,
  disabled: Schema.Boolean,
  groups: Schema.Array(GroupId),
  claims: Schema.JsonObject,
})
export type Profile = typeof Profile.Type

export const User = Schema.Struct({
  id: AccountId,
  ...Profile.fields,
  createdAt: Schema.DateTimeUtc,
})
export type User = typeof User.Type

export const displayName = (user: Pick<User, "firstName" | "lastName" | "username">): string => {
  const full = `${user.firstName} ${user.lastName}`.trim()

  return full === "" ? user.username : full
}
