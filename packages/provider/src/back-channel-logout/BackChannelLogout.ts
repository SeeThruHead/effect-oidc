import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { WebUrl } from "../identifier/Uris.ts"
import { Logout, LogoutStepFailed, type LogoutStep, LogoutSteps } from "../logout/Logout.ts"
import { Context, Effect, Layer, Option, Schema } from "effect"
import { LogoutTokens } from "./internal/LogoutTokens.ts"
import { Outbox } from "./internal/LogoutOutbox.ts"

const decodeSettings = Schema.decodeUnknownOption(Schema.Struct({ backchannel_logout_uri: WebUrl }))

const make = Effect.gen(function* () {
  const outbox = yield* Outbox
  yield* Logout

  const notify: LogoutStep = Effect.fn("BackChannelLogout.notify")(
    function* ({ clients, session }) {
      const deliveries = clients.flatMap((client) =>
        Option.toArray(decodeSettings(client.metadata)).map((settings) => ({
          client: client.id,
          uri: settings.backchannel_logout_uri,
          account: session.signIn.account,
          session: session.id,
        })),
      )
      yield* outbox.add(deliveries)

      return []
    },
    Effect.mapError((cause) => new LogoutStepFailed({ cause })),
  )

  return [
    LogoutSteps.entry("backchannel", notify),
    Endpoint.Metadata.entry(
      "backchannel_logout",
      Effect.succeed({
        backchannel_logout_supported: true,
        backchannel_logout_session_supported: true,
      }),
    ),
  ]
})

export class BackChannelLogout extends Context.Service<BackChannelLogout, Feature>()(
  "@effect-oidc/provider/back-channel-logout/BackChannelLogout",
) {
  static readonly layer = Layer.mergeAll(
    Features.layer(BackChannelLogout, make),
    Outbox.layerWorker,
  ).pipe(Layer.provide(Outbox.layer), Layer.provide(LogoutTokens.layer))
}
