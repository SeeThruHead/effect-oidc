import { StoredKey } from "@effect-oidc/keys-rotating/KeySchedule"
import { RotatingKeys } from "@effect-oidc/keys-rotating/RotatingKeys"
import { Effect, Schema } from "effect"
import { Jwk } from "effect/jose"
import { Rpc, RpcGroup } from "effect/rpc"

export class KeysUnreachable extends Schema.TaggedError<
  KeysUnreachable,
  { readonly brand: unique symbol }
>()("KeysUnreachable", {}) {}

export const KeyView = Schema.Struct({
  kid: StoredKey.fields.kid,
  algorithm: StoredKey.fields.algorithm,
  activeFrom: StoredKey.fields.activeFrom,
})

const error = KeysUnreachable

export class KeyRpcs extends RpcGroup.make(
  Rpc.make("keys.list", { success: Schema.Array(KeyView), error }),
  Rpc.make("keys.rotate", { payload: { algorithm: Jwk.AsymmetricAlgorithm }, error }),
) {}

const unreachable = Effect.mapError(() => new KeysUnreachable())

export const layer = KeyRpcs.toLayer(
  Effect.gen(function* () {
    const keys = yield* RotatingKeys

    return KeyRpcs.of({
      "keys.list": () =>
        keys.all.pipe(
          Effect.map((all) =>
            all.map(({ activeFrom, algorithm, kid }) => ({ kid, algorithm, activeFrom })),
          ),
          unreachable,
        ),
      "keys.rotate": ({ algorithm }) => unreachable(keys.rotate(algorithm)),
    })
  }),
)
