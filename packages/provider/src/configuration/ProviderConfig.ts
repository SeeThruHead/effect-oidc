import { Context, Duration, Layer, Record } from "effect"
import { Scope } from "../identifier/Ids.ts"
import type { Issuer } from "../identifier/Uris.ts"

export type Lifetimes = {
  readonly code: Duration.Duration
  readonly accessToken: Duration.Duration
  readonly idToken: Duration.Duration
  readonly refreshToken: Duration.Duration
  readonly session: Duration.Duration
  readonly interaction: Duration.Duration
  readonly consent: Duration.Duration
}

export const defaultLifetimes: Lifetimes = {
  code: Duration.seconds(60),
  accessToken: Duration.hours(1),
  idToken: Duration.hours(1),
  refreshToken: Duration.days(14),
  session: Duration.days(14),
  interaction: Duration.hours(1),
  consent: Duration.days(365),
}

export type ScopeClaims = Readonly<Record<string, ReadonlyArray<string>>>

export const standardScopes: ScopeClaims = {
  openid: ["sub"],
  profile: [
    "name",
    "family_name",
    "given_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "updated_at",
  ],
  email: ["email", "email_verified"],
  address: ["address"],
  phone: ["phone_number", "phone_number_verified"],
  offline_access: [],
}

export type Settings = {
  readonly issuer: Issuer
  readonly scopes: ScopeClaims
  readonly lifetimes: Lifetimes
  readonly acrValues: ReadonlyArray<string>
  readonly sharedSession: boolean
}

export class ProviderConfig extends Context.Service<
  ProviderConfig,
  Settings & { readonly scopeNames: ReadonlyArray<Scope> }
>()("@effect-oidc/provider/configuration/ProviderConfig") {
  static readonly layer = (options: {
    readonly issuer: Issuer
    readonly scopes?: ScopeClaims
    readonly lifetimes?: Partial<Lifetimes>
    readonly acrValues?: ReadonlyArray<string>
    readonly sharedSession?: boolean
  }) => {
    const scopes = options.scopes ?? standardScopes

    return Layer.succeed(
      ProviderConfig,
      ProviderConfig.of({
        issuer: options.issuer,
        scopes,
        scopeNames: Record.keys(scopes).map((name) => Scope.make(name)),
        lifetimes: { ...defaultLifetimes, ...options.lifetimes },
        acrValues: options.acrValues ?? [],
        sharedSession: options.sharedSession ?? true,
      }),
    )
  }
}
