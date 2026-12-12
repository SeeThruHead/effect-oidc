import { Context, Effect, HashMap, Layer, Option, Schema } from "effect"
import { Client } from "./Client.ts"
import type { ClientId } from "../identifier/Ids.ts"
import * as Table from "../storage/Table.ts"

export class ClientRegistryError extends Schema.TaggedError<
  ClientRegistryError,
  { readonly brand: unique symbol }
>()("ClientRegistryError", { cause: Schema.Defect() }) {}

const asRegistryError = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new ClientRegistryError({ cause }))

export class ClientRegistry extends Context.Service<
  ClientRegistry,
  {
    readonly find: (id: ClientId) => Effect.Effect<Option.Option<Client>, ClientRegistryError>
  }
>()("@effect-oidc/provider/client/ClientRegistry") {
  static readonly layerStatic = (clients: ReadonlyArray<Client>) => {
    const known = HashMap.fromIterable(clients.map((client) => [client.id, client] as const))

    return Layer.succeed(
      ClientRegistry,
      ClientRegistry.of({ find: (id) => Effect.succeed(HashMap.get(known, id)) }),
    )
  }

  static readonly layerStaticAndRecords = (clients: ReadonlyArray<Client>) =>
    Layer.effect(
      ClientRegistry,
      Effect.gen(function* () {
        const table = yield* Table.make("clients", Client)
        const known = HashMap.fromIterable(clients.map((client) => [client.id, client] as const))

        const find = Effect.fn("ClientRegistry.find")(function* (id: ClientId) {
          const fixed = HashMap.get(known, id)

          return Option.isSome(fixed) ? fixed : yield* asRegistryError(table.find(id))
        })

        return ClientRegistry.of({ find })
      }),
    )

  static readonly layerRecords = Layer.effect(
    ClientRegistry,
    Effect.gen(function* () {
      const table = yield* Table.make("clients", Client)

      return ClientRegistry.of({ find: (id) => asRegistryError(table.find(id)) })
    }),
  )
}
