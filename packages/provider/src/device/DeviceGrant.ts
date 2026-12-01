import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import { allowsGrant, type Client } from "../client/Client.ts"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import type { Scope } from "../identifier/Ids.ts"
import { UnauthorizedClient, orServerError } from "../endpoint/OAuthError.ts"
import * as Parameters from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { RequestExtensions } from "../authorization/RequestExtensions.ts"
import { Scopes } from "../account/Scopes.ts"
import { words } from "../endpoint/SpaceDelimited.ts"
import { GrantTypes, presentedBy, type GrantType } from "../token/TokenEndpoint.ts"
import { Context, Effect, Layer, Schema } from "effect"
import { DeviceCode, Devices, GRANT_TYPE, shownCode } from "./Devices.ts"
import * as Polling from "../polling/Polling.ts"

const PATH = "/device_authorization"

const decodeStart = Parameters.decode(Schema.Struct({ scope: Schema.optionalKey(Schema.String) }))

const decodePoll = Parameters.decode(Schema.Struct({ device_code: Schema.String }))

const decodeCode = Schema.decodeEffect(DeviceCode)

const isKept = (client: Client, scope: Scope): boolean =>
  scope !== "offline_access" || allowsGrant(client, "refresh_token")

const make = Effect.gen(function* () {
  const { issuer } = yield* ProviderConfig
  const known = yield* Scopes
  const requestExtensions = yield* RequestExtensions
  const authentication = yield* ClientAuthentication
  const devices = yield* Devices
  const redeem = yield* Polling.makeExchange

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

  const exchange: GrantType = Effect.fn("DeviceGrant.exchange")(function* ({
    client,
    parameters,
    presented,
  }) {
    const { device_code } = yield* decodePoll(parameters)
    const code = yield* Effect.mapError(decodeCode(device_code), () => Polling.invalidGrant)
    const seen = yield* devices.approved(code, client.id)
    const poll = devices.poll(code, client.id, seen).pipe(orServerError)

    return yield* redeem({ client, presented, seen, poll })
  }, orServerError)

  return [
    GrantTypes.entry(GRANT_TYPE, exchange),
    ...Endpoint.features(
      {
        name: "device_authorization",
        path: PATH,
        methods: ["POST"],
        crossOrigin: true,
        handle: (call) =>
          Effect.catch(begin(call), (error) => Effect.succeed(Endpoint.failed("Basic")(error))),
      },
      Effect.succeed({ device_authorization_endpoint: `${issuer}${PATH}` }),
    ),
  ]
})

export class DeviceGrant extends Context.Service<DeviceGrant, Feature>()(
  "@effect-oidc/provider/device/DeviceGrant",
) {
  static readonly layer = Features.layer(DeviceGrant, make).pipe(Layer.provideMerge(Devices.layer))
}
