import { isConfidentialClient, type Client } from "../client/Client.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import { Duration, Effect, Layer, Option, Schema } from "effect"
import type { Jwk } from "effect/jose"

export const algorithms: ReadonlyArray<Jwk.AsymmetricAlgorithm> = ["PS256", "ES256", "EdDSA"]

export const longestRequest = Duration.hours(1)

const methods: ReadonlyArray<string> = [
  "private_key_jwt",
  "tls_client_auth",
  "self_signed_tls_client_auth",
]

const decodeProfile = Schema.decodeUnknownOption(
  Schema.Struct({ security_profile: Schema.Literals(["fapi2", "fapi2-message-signing"]) }),
)
type Profile = "fapi2" | "fapi2-message-signing"

const decodeCertificateBound = Schema.decodeUnknownOption(
  Schema.Struct({ tls_client_certificate_bound_access_tokens: Schema.Literal(true) }),
)

const profileOf = (client: Client): Option.Option<Profile> =>
  Option.map(decodeProfile(client.metadata), (settings) => settings.security_profile)

const proves = ({ authentication }: Client): boolean =>
  isConfidentialClient(authentication) && methods.includes(authentication.method)

const binding = ({ metadata }: Client) =>
  Option.isSome(decodeCertificateBound(metadata)) ? {} : { dpop_bound_access_tokens: true }

const signing = (profile: Profile) =>
  profile === "fapi2" ? {} : { require_signed_request_object: true }

const DEFAULT_ALGORITHM = "PS256"

const RESPONSE_ALGORITHM = "authorization_signed_response_alg"

const allowedOr = (algorithm: Schema.Json | undefined): string =>
  algorithms.find((allowed) => allowed === algorithm) ?? DEFAULT_ALGORITHM

const held = (client: Client, profile: Profile): Client => ({
  ...client,
  pkce: "Required",
  redirectUris: client.redirectUris.filter((uri) => uri.startsWith("https:")),
  responseTypes: ["code"],
  grantTypes: client.grantTypes.filter((name) => name !== "implicit"),
  idTokenAlgorithm: allowedOr(client.idTokenAlgorithm),
  metadata: {
    ...client.metadata,
    ...binding(client),
    ...signing(profile),
    [RESPONSE_ALGORITHM]: allowedOr(client.metadata[RESPONSE_ALGORITHM]),
    require_pushed_authorization_requests: true,
    refresh_token_rotation: false,
  },
})

export const withProfile = (client: Client): Option.Option<Client> =>
  Option.match(profileOf(client), {
    onNone: () => Option.some(client),
    onSome: (profile) => (proves(client) ? Option.some(held(client, profile)) : Option.none()),
  })

export const layer = Layer.effect(
  ClientRegistry,
  Effect.gen(function* () {
    const clients = yield* ClientRegistry

    return ClientRegistry.of({
      find: (id) => Effect.map(clients.find(id), Option.flatMap(withProfile)),
    })
  }),
)
