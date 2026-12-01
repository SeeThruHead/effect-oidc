import {
  AccountProvider,
  AccountProviderError,
} from "@effect-oidc/provider/account/AccountProvider"
import { ClientRegistry, ClientRegistryError } from "@effect-oidc/provider/client/ClientRegistry"
import { Records, RecordsError } from "@effect-oidc/provider/storage/Records"
import { Context, Effect, Layer, Option, Ref } from "effect"

export class Faults extends Context.Service<Faults, Ref.Ref<ReadonlyArray<string>>>()(
  "@effect-oidc/end-to-end/Faults",
) {
  static readonly layer = Layer.effect(Faults, Ref.make<ReadonlyArray<string>>([]))
}

const broken = new RecordsError({ operation: "any", cause: "down" })

export const records = Layer.effect(
  Records,
  Effect.gen(function* () {
    const real = yield* Records
    const faults = yield* Faults

    const guard = <A>(operation: string, effect: Effect.Effect<A, RecordsError>) =>
      Effect.flatMap(Ref.get(faults), (down) =>
        down.includes(operation) ? Effect.fail(broken) : effect,
      )

    return Records.of({
      insert: (record) => guard(`insert ${record.table}`, real.insert(record)),
      put: (record) => guard(`insert ${record.table}`, real.put(record)),
      find: (address) => guard(`find ${address.table}`, real.find(address)),
      tagged: (table, tag) => guard(`tagged ${table}`, real.tagged(table, tag)),
      replace: (address, expected, value) =>
        Effect.flatMap(Ref.get(faults), (down) =>
          down.includes("conflict")
            ? Effect.succeed(false)
            : real.replace(address, expected, value),
        ),
      remove: (address) =>
        Effect.flatMap(Ref.get(faults), (down) =>
          down.includes("lost")
            ? Effect.succeed(false)
            : guard(`remove ${address.table}`, real.remove(address)),
        ),
      purge: (now) => guard("purge", real.purge(now)),
    })
  }),
).pipe(Layer.provide(Records.layerMemory))

export const clients = (real: Layer.Layer<ClientRegistry, never, Records>) =>
  Layer.effect(
    ClientRegistry,
    Effect.gen(function* () {
      const registry = yield* ClientRegistry
      const faults = yield* Faults

      return ClientRegistry.of({
        find: Effect.fnUntraced(function* (id) {
          const down = yield* Ref.get(faults)
          if (down.includes("clients")) return yield* new ClientRegistryError({ cause: "down" })
          if (down.includes("no clients")) return Option.none()
          if (down.includes("client gone after")) yield* Ref.set(faults, ["no clients"])

          return yield* registry.find(id)
        }),
      })
    }),
  ).pipe(Layer.provide(real))

export const accounts = (real: Layer.Layer<AccountProvider>) =>
  Layer.effect(
    AccountProvider,
    Effect.gen(function* () {
      const provider = yield* AccountProvider
      const faults = yield* Faults

      return AccountProvider.of({
        find: Effect.fnUntraced(function* (id) {
          const down = yield* Ref.get(faults)
          if (down.includes("accounts")) return yield* new AccountProviderError({ cause: "down" })

          return down.includes("account gone")
            ? yield* Effect.succeedNone
            : yield* provider.find(id)
        }),
      })
    }),
  ).pipe(Layer.provide(real))

export const during = <A, E, R>(fault: string, effect: Effect.Effect<A, E, R>) =>
  Effect.flatMap(Faults, (faults) =>
    Effect.acquireUseRelease(
      Ref.set(faults, [fault]),
      () => effect,
      () => Ref.set(faults, []),
    ),
  )
