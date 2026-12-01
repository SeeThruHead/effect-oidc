import { Grants } from "@effect-oidc/provider/grant/Grants"
import type { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Sessions } from "@effect-oidc/provider/session/Sessions"
import { Context, Effect, Layer, Schema } from "effect"

export class SignOutFailed extends Schema.TaggedError<
  SignOutFailed,
  { readonly brand: unique symbol }
>()("SignOutFailed", { cause: Schema.Defect() }) {}

export class SignOut extends Context.Service<
  SignOut,
  { readonly everywhere: (account: AccountId) => Effect.Effect<void, SignOutFailed> }
>()("@effect-oidc/product/SignOut") {
  static readonly layer = Layer.effect(
    SignOut,
    Effect.gen(function* () {
      const grants = yield* Grants
      const sessions = yield* Sessions

      const everywhere = Effect.fn("SignOut.everywhere")(
        function* (account: AccountId) {
          const open = yield* sessions.ofAccount(account)
          const given = yield* grants.ofAccount(account)
          yield* Effect.forEach(open, sessions.end, { discard: true })
          yield* Effect.forEach(given, ({ id }) => grants.revoke(id), { discard: true })
        },
        Effect.mapError((cause) => new SignOutFailed({ cause })),
      )

      return SignOut.of({ everywhere })
    }),
  )
}
