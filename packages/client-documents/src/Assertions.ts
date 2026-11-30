import type { Parameters } from "@effect-oidc/core/Parameters"
import { Option, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"

const TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

const SKEW_SECONDS = 30

export const Audience = Schema.Union([Schema.String, Schema.Array(Schema.String)])

export type Presented = {
  readonly token: string
  readonly issuer: string
  readonly subject: string
}

export type Lifetime = { readonly exp: number; readonly nbf?: number }

const decodeUnverified = Schema.decodeUnknownOption(
  Schema.fromJsonString(Schema.Struct({ iss: Schema.String, sub: Schema.String })),
)

export const presentedIn = (parameters: Parameters): Option.Option<Presented> => {
  const token = parameters["client_assertion"]
  if (token === undefined || parameters["client_assertion_type"] !== TYPE) return Option.none()
  const payload = Result.getSuccess(Base64Url.decodeString(token.split(".")[1] ?? ""))

  return Option.map(Option.flatMap(payload, decodeUnverified), ({ iss, sub }) => ({
    token,
    issuer: iss,
    subject: sub,
  }))
}

export const isFromClient = ({ issuer, subject }: Presented): boolean => issuer === subject

export const isCurrent = (now: number, { exp, nbf }: Lifetime): boolean => {
  if (exp <= now - SKEW_SECONDS) return false

  return nbf === undefined || nbf <= now + SKEW_SECONDS
}

export const forgetAfter = ({ exp }: Lifetime): number => exp + SKEW_SECONDS
