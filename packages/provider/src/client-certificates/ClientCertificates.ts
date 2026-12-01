import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import type { Client } from "../client/Client.ts"
import {
  type Method,
  type Presented,
  AuthenticationMethods,
} from "../client/ClientAuthentication.ts"
import { ConfirmationKinds } from "../token/Confirmations.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { InvalidRequest, orServerError } from "../endpoint/OAuthError.ts"
import { TokenChecks, type TokenCheck } from "../token/TokenEndpoint.ts"
import { TokenRules, type TokenRule } from "../token/TokenRules.ts"
import { WebUrl } from "../identifier/Uris.ts"
import { Context, Effect, Option, Record, Schema } from "effect"
import { Digest } from "effect/crypto"
import { Base64, Base64Url } from "effect/encoding"
import { Certificates, type AlternativeName, type Certificate } from "./Certificates.ts"
import { bytesIn } from "./internal/Header.ts"
import { sameAddress, sameName } from "./internal/Sameness.ts"

const PROOF = "certificate"

const CONFIRMATION = "x5t#S256"

const VERIFIED = "tls_client_auth"

const SELF_SIGNED = "self_signed_tls_client_auth"

const KeySet = Schema.Struct({
  keys: Schema.Array(
    Schema.Struct({
      x5c: Schema.optionalKey(Schema.Array(Schema.String)),
      [CONFIRMATION]: Schema.optionalKey(Schema.String),
    }),
  ),
})
type KeySet = typeof KeySet.Type

const decodeSource = Schema.decodeUnknownOption(
  Schema.Struct({
    jwks: Schema.optionalKey(KeySet),
    jwks_uri: Schema.optionalKey(WebUrl),
  }),
)

const decodeKeySet = Schema.decodeEffect(Schema.fromJsonString(KeySet))

const noKeys: KeySet = { keys: [] }

const Expected = Schema.Struct({
  tls_client_auth_subject_dn: Schema.optionalKey(Schema.String),
  tls_client_auth_san_dns: Schema.optionalKey(Schema.String),
  tls_client_auth_san_uri: Schema.optionalKey(Schema.String),
  tls_client_auth_san_ip: Schema.optionalKey(Schema.String),
  tls_client_auth_san_email: Schema.optionalKey(Schema.String),
})
type Expected = typeof Expected.Type

const decodeExpected = Schema.decodeUnknownOption(Expected)

const decodeDemand = Schema.decodeUnknownOption(
  Schema.Struct({ tls_client_certificate_bound_access_tokens: Schema.Literal(true) }),
)

type Shown = Certificate & { readonly der: string; readonly thumbprint: string }

type Check = (certificate: Certificate, wanted: string) => boolean

const has =
  (kind: AlternativeName["kind"], same: (one: string, other: string) => boolean): Check =>
  ({ alternativeNames }, wanted) =>
    alternativeNames.some((name) => name.kind === kind && same(name.value, wanted))

const exactly = (one: string, other: string): boolean => one === other

const anyCase = (one: string, other: string): boolean => one.toLowerCase() === other.toLowerCase()

const checks: { readonly [Name in keyof Expected]-?: Check } = {
  tls_client_auth_subject_dn: ({ subject }, wanted) => sameName(subject, wanted),
  tls_client_auth_san_dns: has("dns", anyCase),
  tls_client_auth_san_uri: has("uri", exactly),
  tls_client_auth_san_ip: has("ip", sameAddress),
  tls_client_auth_san_email: has("email", exactly),
}

const fits = (client: Client, certificate: Certificate): boolean => {
  const wanted = Option.getOrElse(decodeExpected(client.metadata), (): Expected => ({}))
  const results = Record.toEntries(checks).flatMap(([name, check]) => {
    const value = wanted[name]

    return value === undefined ? [] : [check(certificate, value)]
  })

  return results.length === 1 && results.every((isFitting) => isFitting)
}

const isAmong = ({ keys }: KeySet, certificate: Shown): boolean =>
  keys.some(
    (key) => key[CONFIRMATION] === certificate.thumbprint || key.x5c?.[0] === certificate.der,
  )

const carriesNothingElse = ({ authorization, parameters }: Presented): boolean => {
  if (Option.isSome(authorization)) return false

  return parameters["client_secret"] === undefined && parameters["client_assertion"] === undefined
}

const missing = new InvalidRequest({ description: "a client certificate is required" })

export type Options = {
  readonly trust: "AnyCertificate" | "VerifiedByProxy"
  readonly aliases?: Readonly<Record<string, string>>
}

export class ClientCertificates extends Context.Service<ClientCertificates, Feature>()(
  "@effect-oidc/provider/client-certificates/ClientCertificates",
) {
  static readonly layer = ({ aliases, trust }: Options) =>
    Features.layer(
      ClientCertificates,
      Effect.gen(function* () {
        const certificates = yield* Certificates
        const digest = yield* Digest.Digest
        const documents = yield* ClientDocuments
        const name = trust === "VerifiedByProxy" ? VERIFIED : SELF_SIGNED

        const certificateIn = Effect.fnUntraced(function* (header: string) {
          const bytes = yield* Effect.fromOption(bytesIn(header))
          const certificate = yield* certificates.read(bytes)
          const hash = yield* digest.digest(Digest.sha256, bytes)
          const shown: Shown = {
            ...certificate,
            der: Base64.encode(bytes),
            thumbprint: Base64Url.encode(hash),
          }

          return shown
        })

        const thumbprintIn = Effect.fnUntraced(function* (proofs: Endpoint.Call["proofs"]) {
          const certificate = yield* Effect.option(certificateIn(proofs[PROOF] ?? ""))

          return Option.map(certificate, ({ thumbprint }) => thumbprint)
        })

        const keysOf = Effect.fnUntraced(function* (client: Client) {
          const { jwks, jwks_uri } = Option.getOrElse(decodeSource(client.metadata), () => ({
            jwks: noKeys,
            jwks_uri: undefined,
          }))
          if (jwks_uri === undefined) return jwks ?? noKeys

          const text = yield* documents.text(jwks_uri)

          return yield* decodeKeySet(text)
        })

        const isItsOwn = Effect.fnUntraced(function* (client: Client, certificate: Shown) {
          if (trust === "VerifiedByProxy") return fits(client, certificate)

          const keys = yield* keysOf(client)

          return isAmong(keys, certificate)
        })

        const accepts = Effect.fn("ClientCertificates.accepts")(
          function* (client: Client, header: string) {
            if (client.authentication._tag === "Public") return true
            if (client.authentication.method !== name) return false

            const certificate = yield* certificateIn(header)

            return yield* isItsOwn(client, certificate)
          },
          Effect.catch((error) => Effect.as(Effect.logDebug(error), false)),
        )

        const method: Method = {
          claim: (presented) =>
            Option.all({
              client: Option.fromUndefinedOr(presented.parameters["client_id"]),
              header: Option.fromUndefinedOr(presented.proofs[PROOF]),
            }).pipe(
              Option.filter(() => carriesNothingElse(presented)),
              Option.map(({ client, header }) => ({
                client,
                verify: (found) => accepts(found, header),
              })),
            ),
        }

        const bindingFor = Effect.fnUntraced(function* (client: Client, presented: Presented) {
          if (Option.isNone(decodeDemand(client.metadata))) return {}

          const thumbprint = yield* thumbprintIn(presented.proofs)
          if (Option.isNone(thumbprint)) return yield* missing

          return { bound: { [CONFIRMATION]: thumbprint.value } }
        }, orServerError)

        const check: TokenCheck = ({ client, presented }) =>
          Effect.asVoid(bindingFor(client, presented))

        const rule: TokenRule = ({ client, presented }) => bindingFor(client, presented)

        return [
          AuthenticationMethods.entry(name, method),
          TokenChecks.entry("mtls", check),
          TokenRules.entry("mtls", rule),
          ConfirmationKinds.entry(CONFIRMATION, {
            scheme: "Bearer",
            confirms: Effect.fn("ClientCertificates.confirms")(function* (value, { call }) {
              const thumbprint = yield* thumbprintIn(call.proofs)

              return Option.contains(thumbprint, value)
            }),
          }),
          Endpoint.Metadata.entry(
            "mtls",
            Effect.succeed({
              tls_client_certificate_bound_access_tokens: true,
              ...(aliases === undefined ? {} : { mtls_endpoint_aliases: { ...aliases } }),
            }),
          ),
        ]
      }),
    )
}
