import { Schema } from "effect"

const base64url = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]+$/))

export const RpId = Schema.String.check(
  Schema.isPattern(/^(?=.{1,253}$)[a-z0-9-]+(\.[a-z0-9-]+)*$/),
).pipe(Schema.brand("RpId"))
export type RpId = typeof RpId.Type

export const CredentialId = base64url.pipe(Schema.brand("CredentialId"))
export type CredentialId = typeof CredentialId.Type

export const Challenge = base64url.pipe(Schema.brand("Challenge"))
export type Challenge = typeof Challenge.Type

export const RpIdHash = base64url.pipe(Schema.brand("RpIdHash"))
export type RpIdHash = typeof RpIdHash.Type

export const Origin = Schema.String.check(
  Schema.makeFilter((text) => URL.canParse(text) && new URL(text).origin === text, {
    expected: "an origin",
  }),
).pipe(Schema.brand("Origin"))
export type Origin = typeof Origin.Type
