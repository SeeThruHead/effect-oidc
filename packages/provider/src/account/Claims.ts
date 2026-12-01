import { Array, Record, Schema } from "effect"
import type { Scope } from "../identifier/Ids.ts"
import type { ScopeClaims } from "../configuration/ProviderConfig.ts"

const Individual = Schema.NullOr(
  Schema.Struct({
    essential: Schema.optionalKey(Schema.Boolean),
    value: Schema.optionalKey(Schema.Json),
    values: Schema.optionalKey(Schema.Array(Schema.Json)),
  }),
)

const Section = Schema.Record(Schema.String, Individual)

export type ClaimSet = Readonly<Record<string, Schema.Json>>

export const ClaimsRequest = Schema.Struct({
  userinfo: Schema.optionalKey(Section),
  id_token: Schema.optionalKey(Section),
})
export type ClaimsRequest = typeof ClaimsRequest.Type

export type Destination = keyof ClaimsRequest

export const requestedClaims = (
  request: ClaimsRequest | undefined,
  destination: Destination,
): ReadonlyArray<string> => Record.keys(request?.[destination] ?? {})

export const scopeClaims = (
  scopes: ReadonlyArray<Scope>,
  known: ScopeClaims,
): ReadonlyArray<string> => scopes.flatMap((scope) => known[scope] ?? [])

const isAllowed = (names: ReadonlyArray<string>) => (_: Schema.Json, name: string) =>
  name !== "sub" && names.includes(name)

export const pick = (claims: ClaimSet, names: ReadonlyArray<string>): ClaimSet =>
  Record.filter(claims, isAllowed(Array.dedupe(names)))
