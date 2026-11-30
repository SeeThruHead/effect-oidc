import { allowsGrant, type Client } from "@effect-oidc/core/Client"
import { ClientAuthentication, type Presented } from "@effect-oidc/core/ClientAuthentication"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { Grants } from "@effect-oidc/core/Grants"
import type { GrantId, Scope } from "@effect-oidc/core/Ids"
import {
  AccessDenied,
  AuthorizationPending,
  ExpiredToken,
  InvalidGrant,
  SlowDown,
  UnauthorizedClient,
  orServerError,
} from "@effect-oidc/core/OAuthError"
import * as Parameters from "@effect-oidc/core/Parameters"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { RequestExtensions } from "@effect-oidc/core/RequestExtensions"
import { Scopes } from "@effect-oidc/core/Scopes"
import { words } from "@effect-oidc/core/SpaceDelimited"
import { GrantTypes, presentedBy, type GrantType } from "@effect-oidc/core/TokenEndpoint"
import { TokenIssuer } from "@effect-oidc/core/TokenIssuer"
import { Effect, Layer, Option, Schema } from "effect"
import { DeviceCode, Devices, GRANT_TYPE, shownCode } from "./Devices.ts"

const PATH = "/device_authorization"

const decodeStart = Parameters.decode(Schema.Struct({ scope: Schema.optionalKey(Schema.String) }))

const decodePoll = Parameters.decode(Schema.Struct({ device_code: Schema.String }))

const decodeCode = Schema.decodeEffect(DeviceCode)

const invalidGrant = new InvalidGrant({ description: "the device code is not valid" })

const isKept = (client: Client, scope: Scope): boolean =>
  scope !== "offline_access" || allowsGrant(client, "refresh_token")

const Endpoints = Layer.effectDiscard(
  Effect.gen(function* () {
    const { issuer } = yield* ProviderConfig
    const known = yield* Scopes
    const requestExtensions = yield* RequestExtensions
    const authentication = yield* ClientAuthentication
    const devices = yield* Devices
    const grants = yield* Grants
    const grantTypes = yield* GrantTypes
    const tokens = yield* TokenIssuer

    const scopesFor = Effect.fnUntraced(function* (client: Client, asked: string | undefined) {
      const names = words(asked ?? "")
      const scopeNames = yield* known.names

      return client.scopes
        .filter((scope) => names.includes(scope) && scopeNames.includes(scope))
        .filter((scope) => isKept(client, scope))
    })

    const begin = Effect.fn("DeviceGrant.begin")(function* (call: Endpoint.Call) {
      const presented = yield* presentedBy(call)
      const client = yield* authentication.authenticate(presented)
      if (!allowsGrant(client, GRANT_TYPE))
        return yield* new UnauthorizedClient({ description: "the client may not use devices" })

      const { parameters } = presented
      const { scope } = yield* decodeStart(parameters)
      const scopes = yield* scopesFor(client, scope)
      const extensions = yield* requestExtensions.read({ client, parameters, scopes })
      const started = yield* devices.start(client, { scopes, extensions })
      const userCode = shownCode(started.userCode)

      return Endpoint.document({
        device_code: started.deviceCode,
        user_code: userCode,
        verification_uri: started.verificationUri,
        verification_uri_complete: `${started.verificationUri}?user_code=${userCode}`,
        expires_in: started.expiresIn,
        interval: started.interval,
      })
    }, orServerError)

    const planFor = Effect.fnUntraced(function* (options: {
      readonly client: Client
      readonly id: GrantId
      readonly presented: Presented
    }) {
      const { client, presented } = options
      const grant = yield* grants.active(options.id)
      const plan = yield* tokens.plan({ client, grant, scopes: grant.scopes, presented })

      return { grant, plan }
    })

    const exchange: GrantType = Effect.fn("DeviceGrant.exchange")(
      function* ({ client, parameters, presented }) {
        const { device_code } = yield* decodePoll(parameters)
        const code = yield* Effect.mapError(decodeCode(device_code), () => invalidGrant)
        const seen = yield* devices.approved(code, client.id)
        const planned = yield* Effect.transposeOption(
          Option.map(seen, (id) => planFor({ client, id, presented })),
        )
        const polled = yield* devices.poll(code, client.id, seen)
        switch (polled.outcome) {
          case "Pending":
            return yield* new AuthorizationPending({ description: "nobody has answered yet" })
          case "TooSoon":
            return yield* new SlowDown({ description: "wait longer between polls" })
          case "Denied":
            return yield* new AccessDenied({ description: "the user declined" })
          case "Expired":
            return yield* new ExpiredToken({ description: "the device code has run out" })
          case "Unknown":
            return yield* invalidGrant
          case "Redeemed": {
            const { grant, plan } = yield* Effect.fromOption(planned)

            return yield* tokens.issue({ client, grant, plan })
          }
        }
      },
      Effect.catchTag(["GrantRefused", "AccountGone", "NoSuchElementError"], () =>
        Effect.fail(invalidGrant),
      ),
      orServerError,
    )

    yield* grantTypes.add(GRANT_TYPE, exchange)
    yield* Endpoint.install(
      {
        name: "device_authorization",
        path: PATH,
        methods: ["POST"],
        crossOrigin: true,
        handle: (call) =>
          Effect.catch(begin(call), (error) => Effect.succeed(Endpoint.failed("Basic")(error))),
      },
      Effect.succeed({ device_authorization_endpoint: `${issuer}${PATH}` }),
    )
  }),
)

export const layer = Endpoints.pipe(Layer.provideMerge(Devices.layer))
