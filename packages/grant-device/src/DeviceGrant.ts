import { allowsGrant, type Client } from "@effect-oidc/core/Client"
import { ClientAuthentication } from "@effect-oidc/core/ClientAuthentication"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { Grants } from "@effect-oidc/core/Grants"
import type { Scope } from "@effect-oidc/core/Ids"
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
    const { issuer, scopeNames } = yield* ProviderConfig
    const authentication = yield* ClientAuthentication
    const devices = yield* Devices
    const grants = yield* Grants
    const grantTypes = yield* GrantTypes
    const tokens = yield* TokenIssuer

    const scopesFor = (client: Client, asked: string | undefined): ReadonlyArray<Scope> => {
      const names = words(asked ?? "")

      return client.scopes
        .filter((scope) => names.includes(scope) && scopeNames.includes(scope))
        .filter((scope) => isKept(client, scope))
    }

    const begin = Effect.fn("DeviceGrant.begin")(function* (call: Endpoint.Call) {
      const presented = yield* presentedBy(call)
      const client = yield* authentication.authenticate(presented)
      if (!allowsGrant(client, GRANT_TYPE))
        return yield* new UnauthorizedClient({ description: "the client may not use devices" })

      const { scope } = yield* decodeStart(presented.parameters)
      const started = yield* devices.start(client, scopesFor(client, scope))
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

    const exchange: GrantType = Effect.fn("DeviceGrant.exchange")(
      function* ({ client, parameters }) {
        const { device_code } = yield* decodePoll(parameters)
        const code = yield* Effect.mapError(decodeCode(device_code), () => invalidGrant)
        const polled = yield* devices.poll(code, client.id)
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
            const id = yield* Effect.fromOption(Option.fromUndefinedOr(polled.device.grant))
            const grant = yield* grants.active(id)

            return yield* tokens.issue({ client, grant, scopes: grant.scopes })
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
