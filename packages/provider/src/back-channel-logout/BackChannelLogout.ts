import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import type { AccountId } from "../identifier/Ids.ts"
import { WebUrl } from "../identifier/Uris.ts"
import {
  Logout,
  LogoutStepFailed,
  LogoutSteps,
  type Left,
  type LogoutStep,
} from "../logout/Logout.ts"
import { Array, Context, Effect, Layer, Option, Schema } from "effect"
import { LogoutTokens } from "./internal/LogoutTokens.ts"
import { Outbox, type Delivery } from "./internal/LogoutOutbox.ts"

const decodeSettings = Schema.decodeUnknownOption(Schema.Struct({ backchannel_logout_uri: WebUrl }))

const told = (account: AccountId, { client, sessions }: Left): ReadonlyArray<Delivery> =>
  Option.match(decodeSettings(client.metadata), {
    onNone: () => [],
    onSome: ({ backchannel_logout_uri }) => {
      const delivery = { client: client.id, uri: backchannel_logout_uri, account }

      return Array.match(sessions, {
        onEmpty: () => [delivery],
        onNonEmpty: Array.map((session) => ({ ...delivery, session })),
      })
    },
  })

const make = Effect.gen(function* () {
  const outbox = yield* Outbox
  yield* Logout

  const notify: LogoutStep = Effect.fn("BackChannelLogout.notify")(
    function* ({ account, left }) {
      yield* outbox.add(left.flatMap((each) => told(account, each)))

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
