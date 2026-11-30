import * as Waiting from "@effect-oidc/grant-device/Waiting"
import { Context, Layer, type Effect } from "effect"

export class Requests extends Context.Service<
  Requests,
  Effect.Success<ReturnType<typeof Waiting.make>>
>()("@effect-oidc/ciba/Requests") {
  static readonly layer = Layer.effect(Requests, Waiting.make("ciba-requests"))
}
