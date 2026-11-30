import { ClientDocuments } from "@effect-oidc/client-documents/ClientDocuments"
import type { Client } from "@effect-oidc/core/Client"
import {
  ClientAuthentication,
  type Method,
  type Presented,
} from "@effect-oidc/core/ClientAuthentication"
import { Confirmations } from "@effect-oidc/core/Confirmations"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { InvalidRequest, orServerError } from "@effect-oidc/core/OAuthError"
import { TokenChecks, type TokenCheck } from "@effect-oidc/core/TokenEndpoint"
import { TokenRules, type TokenRule } from "@effect-oidc/core/TokenRules"
import { WebUrl } from "@effect-oidc/core/Uris"
import { Effect, Layer, Option, Record, Schema } from "effect"
import { Digest } from "effect/crypto"
import * as Certificate from "./Certificate.ts"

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

type Check = (certificate: Certificate.Certificate, wanted: string) => boolean

const has =
  (
    kind: Certificate.AlternativeName["kind"],
    same: (one: string, other: string) => boolean,
  ): Check =>
  ({ alternativeNames }, wanted) =>
    alternativeNames.some((name) => name.kind === kind && same(name.value, wanted))

const exactly = (one: string, other: string): boolean => one === other

const anyCase = (one: string, other: string): boolean => one.toLowerCase() === other.toLowerCase()

const checks: { readonly [Name in keyof Expected]-?: Check } = {
  tls_client_auth_subject_dn: ({ subject }, wanted) =>
    Certificate.spaceless(subject) === Certificate.spaceless(wanted),
  tls_client_auth_san_dns: has("dns", anyCase),
  tls_client_auth_san_uri: has("uri", exactly),
  tls_client_auth_san_ip: has("ip", Certificate.sameAddress),
  tls_client_auth_san_email: has("email", exactly),
}

const fits = (client: Client, certificate: Certificate.Certificate): boolean => {
  const wanted = Option.getOrElse(decodeExpected(client.metadata), (): Expected => ({}))
  const results = Record.toEntries(checks).flatMap(([name, check]) => {
    const value = wanted[name]

    return value === undefined ? [] : [check(certificate, value)]
  })

  return results.length === 1 && results.every((isFitting) => isFitting)
}

const isAmong = ({ keys }: KeySet, certificate: Certificate.Certificate): boolean =>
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

export const layer = ({ aliases, trust }: Options) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const authentication = yield* ClientAuthentication
      const tokenChecks = yield* TokenChecks
      const confirmations = yield* Confirmations
      const digest = yield* Digest.Digest
      const documents = yield* ClientDocuments
      const metadata = yield* Endpoint.Metadata
      const rules = yield* TokenRules
      const name = trust === "VerifiedByProxy" ? VERIFIED : SELF_SIGNED

      const certificateIn = Effect.fnUntraced(
        function* (header: string) {
          const bytes = yield* Effect.fromOption(Certificate.bytesIn(header))

          return yield* Certificate.read(bytes)
        },
        Effect.provideService(Digest.Digest, digest),
      )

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

      const isItsOwn = Effect.fnUntraced(function* (
        client: Client,
        certificate: Certificate.Certificate,
      ) {
        if (trust === "VerifiedByProxy") return fits(client, certificate)

        const keys = yield* keysOf(client)

        return isAmong(keys, certificate)
      })

      const accepts = Effect.fn("Mtls.accepts")(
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

      yield* authentication.methods.add(name, method)
      yield* tokenChecks.add("mtls", check)
      yield* rules.add("mtls", rule)
      yield* confirmations.registry.add(CONFIRMATION, {
        scheme: "Bearer",
        confirms: Effect.fn("Mtls.confirms")(function* (value, { call }) {
          const thumbprint = yield* thumbprintIn(call.proofs)

          return Option.contains(thumbprint, value)
        }),
      })
      yield* metadata.add(
        "mtls",
        Effect.succeed({
          tls_client_certificate_bound_access_tokens: true,
          ...(aliases === undefined ? {} : { mtls_endpoint_aliases: { ...aliases } }),
        }),
      )
    }),
  )
