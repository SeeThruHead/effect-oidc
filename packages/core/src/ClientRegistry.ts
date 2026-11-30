import { Context, Effect, HashMap, Layer, Option, Schema } from "effect"
import { Client } from "./Client.ts"
import type { ClientId } from "./Ids.ts"
import * as Table from "./Table.ts"

export class ClientRegistryError extends Schema.TaggedError<
  ClientRegistryError,
  { readonly brand: unique symbol }
>()("ClientRegistryError", { cause: Schema.Defect() }) {}

const asRegistryError = Effect.mapError((cause: unknown) => new ClientRegistryError({ cause }))

export class ClientRegistry extends Context.Service<
  ClientRegistry,
  {
    readonly find: (id: ClientId) => Effect.Effect<Option.Option<Client>, ClientRegistryError>
  }
>()("@effect-oidc/core/ClientRegistry") {
  static readonly layerStatic = (clients: ReadonlyArray<Client>) => {
    const known = HashMap.fromIterable(clients.map((client) => [client.id, client] as const))

    return Layer.succeed(
      ClientRegistry,
      ClientRegistry.of({ find: (id) => Effect.succeed(HashMap.get(known, id)) }),
    )
  }

  static readonly layerRecords = Layer.effect(
    ClientRegistry,
    Effect.gen(function* () {
      const table = yield* Table.make("clients", Client)

      return ClientRegistry.of({ find: (id) => asRegistryError(table.find(id)) })
    }),
  )
}
