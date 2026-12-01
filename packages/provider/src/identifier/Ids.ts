import { Schema } from "effect"

const secret = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{43}$/))

const visibleText = (maximum: number) =>
  Schema.String.check(Schema.isPattern(/^[\x21-\x7e]+$/), Schema.isMaxLength(maximum))

export const ClientId = visibleText(256).pipe(Schema.brand("ClientId"))
export type ClientId = typeof ClientId.Type

export const AccountId = visibleText(255).pipe(Schema.brand("AccountId"))
export type AccountId = typeof AccountId.Type

export const Subject = visibleText(255).pipe(Schema.brand("Subject"))
export type Subject = typeof Subject.Type

export const Scope = Schema.String.check(
  Schema.isPattern(/^[\x21\x23-\x5b\x5d-\x7e]+$/),
  Schema.isMaxLength(256),
).pipe(Schema.brand("Scope"))
export type Scope = typeof Scope.Type

export const GrantId = Schema.String.check(Schema.isUUID(7)).pipe(Schema.brand("GrantId"))
export type GrantId = typeof GrantId.Type

export const SessionId = Schema.String.check(Schema.isUUID(7)).pipe(Schema.brand("SessionId"))
export type SessionId = typeof SessionId.Type

export const AuthorizationCode = secret.pipe(Schema.brand("AuthorizationCode"))
export type AuthorizationCode = typeof AuthorizationCode.Type

export const AccessToken = Schema.String.check(
  Schema.isPattern(/^(?:[A-Za-z0-9_-]{43}|[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2})$/),
  Schema.isMaxLength(8192),
).pipe(Schema.brand("AccessToken"))
export type AccessToken = typeof AccessToken.Type

export const RefreshToken = secret.pipe(Schema.brand("RefreshToken"))
export type RefreshToken = typeof RefreshToken.Type

export const SessionToken = secret.pipe(Schema.brand("SessionToken"))
export type SessionToken = typeof SessionToken.Type

export const BrowserToken = secret.pipe(Schema.brand("BrowserToken"))
export type BrowserToken = typeof BrowserToken.Type

export const InteractionId = secret.pipe(Schema.brand("InteractionId"))
export type InteractionId = typeof InteractionId.Type

export const SecretHash = secret.pipe(Schema.brand("SecretHash"))
export type SecretHash = typeof SecretHash.Type

export const CodeVerifier = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9\-._~]{43,128}$/),
).pipe(Schema.brand("CodeVerifier"))
export type CodeVerifier = typeof CodeVerifier.Type

export const CodeChallenge = secret.pipe(Schema.brand("CodeChallenge"))
export type CodeChallenge = typeof CodeChallenge.Type
