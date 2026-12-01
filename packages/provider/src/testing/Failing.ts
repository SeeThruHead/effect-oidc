import { AccountProvider, AccountProviderError } from "../account/AccountProvider.ts"
import { ClientRegistry, ClientRegistryError } from "../client/ClientRegistry.ts"
import { Records, RecordsError } from "../storage/Records.ts"
import { Context, Effect, Layer, Option, Ref, Schema } from "effect"

export class Faults extends Context.Service<Faults, Ref.Ref<ReadonlyArray<string>>>()(
  "@effect-oidc/provider/testing/Faults",
) {
  static readonly layer = Layer.effect(Faults, Ref.make<ReadonlyArray<string>>([]))
}

const asText = Schema.fromJsonString(Schema.Json)

const written = Schema.encodeEffect(asText)

const read = Schema.decodeEffect(asText)

const throughText = (value: Schema.Json) => written(value).pipe(Effect.flatMap(read), Effect.orDie)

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
      insert: Effect.fnUntraced(function* (record) {
        const value = yield* throughText(record.value)

        return yield* guard(`insert ${record.table}`, real.insert({ ...record, value }))
      }),
      put: Effect.fnUntraced(function* (record) {
        const value = yield* throughText(record.value)

        yield* guard(`insert ${record.table}`, real.put({ ...record, value }))
      }),
      find: (address) => guard(`find ${address.table}`, real.find(address)),
      tagged: (table, tag) => guard(`tagged ${table}`, real.tagged(table, tag)),
      replace: Effect.fnUntraced(function* (address, expected, given) {
        const value = yield* throughText(given)
        const down = yield* Ref.get(faults)
        if (down.includes("conflict")) return false

        return yield* real.replace(address, expected, value)
      }),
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
