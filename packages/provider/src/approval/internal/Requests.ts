import * as Waiting from "../../polling/Waiting.ts"
import { Context, Layer, type Effect } from "effect"

export class Requests extends Context.Service<
  Requests,
  Effect.Success<ReturnType<typeof Waiting.make>>
>()("@effect-oidc/provider/approval/Requests") {
  static readonly layer = Layer.effect(Requests, Waiting.make("ciba-requests"))
}
