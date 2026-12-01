import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { WebUrl } from "../identifier/Uris.ts"
import {
  Logout,
  LogoutStepFailed,
  LogoutSteps,
  type Ended,
  type Left,
  type LogoutStep,
} from "../logout/Logout.ts"
import { Context, Effect, Layer, Option, Schema } from "effect"
import { LogoutTokens } from "./internal/LogoutTokens.ts"
import { Outbox, type Delivery } from "./internal/LogoutOutbox.ts"

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({
    backchannel_logout_uri: WebUrl,
    backchannel_logout_session_required: Schema.optionalKey(Schema.Boolean),
  }),
)

const told = (ended: Ended, { client, sessions }: Left): ReadonlyArray<Delivery> =>
  Option.match(decodeSettings(client.metadata), {
    onNone: () => [],
    onSome: ({ backchannel_logout_session_required, backchannel_logout_uri }) => {
      const delivery = { client: client.id, uri: backchannel_logout_uri, account: ended.account }
      const isAll = ended.scope === "Account" && backchannel_logout_session_required !== true

      return isAll ? [delivery] : sessions.map((session) => ({ ...delivery, session }))
    },
  })

const make = Effect.gen(function* () {
  const outbox = yield* Outbox
  yield* Logout

  const notify: LogoutStep = Effect.fn("BackChannelLogout.notify")(
    function* (ended) {
      yield* outbox.add(ended.left.flatMap((left) => told(ended, left)))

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
