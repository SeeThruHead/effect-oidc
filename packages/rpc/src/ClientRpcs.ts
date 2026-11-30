import { ClientId } from "@effect-oidc/core/Ids"
import { Registrations, type Issued } from "@effect-oidc/registration/Registrations"
import { Effect, Option, Schema } from "effect"
import { Rpc, RpcGroup } from "effect/rpc"

export class ClientRefused extends Schema.TaggedError<
  ClientRefused,
  { readonly brand: unique symbol }
>()("ClientRefused", { description: Schema.String }) {}

export class NoSuchClient extends Schema.TaggedError<
  NoSuchClient,
  { readonly brand: unique symbol }
>()("NoSuchClient", {}) {}

export class ClientsUnavailable extends Schema.TaggedError<
  ClientsUnavailable,
  { readonly brand: unique symbol }
>()("ClientsUnavailable", {}) {}

export const ClientView = Schema.Struct({ client: ClientId, metadata: Schema.JsonObject })

export const NewClient = Schema.Struct({
  ...ClientView.fields,
  secret: Schema.Option(Schema.Redacted(Schema.String)),
  registrationToken: Schema.Redacted(Schema.String),
})

const unknownClient = Schema.Union([NoSuchClient, ClientsUnavailable])

export class ClientRpcs extends RpcGroup.make(
  Rpc.make("clients.register", {
    payload: { metadata: Schema.JsonObject },
    success: NewClient,
    error: Schema.Union([ClientRefused, ClientsUnavailable]),
  }),
  Rpc.make("clients.get", {
    payload: { client: ClientId },
    success: ClientView,
    error: unknownClient,
  }),
  Rpc.make("clients.replace", {
    payload: { client: ClientId, metadata: Schema.JsonObject },
    success: NewClient,
    error: Schema.Union([ClientRefused, NoSuchClient, ClientsUnavailable]),
  }),
  Rpc.make("clients.remove", { payload: { client: ClientId }, error: ClientsUnavailable }),
) {}

const newClient = ({ registered, secret, token }: Issued): typeof NewClient.Type => ({
  client: registered.client,
  metadata: registered.metadata,
  secret,
  registrationToken: token,
})

const refusals = {
  InvalidClientMetadata: ({ description }: { readonly description: string }) =>
    new ClientRefused({ description }),
  InvalidRedirectUri: ({ description }: { readonly description: string }) =>
    new ClientRefused({ description }),
  RecordsError: () => new ClientsUnavailable(),
}

export const layer = ClientRpcs.toLayer(
  Effect.gen(function* () {
    const registrations = yield* Registrations

    const registeredAs = Effect.fnUntraced(function* (client: ClientId) {
      const found = yield* Effect.mapError(
        registrations.find(client),
        () => new ClientsUnavailable(),
      )
      if (Option.isNone(found)) return yield* new NoSuchClient()

      return found.value
    })

    return ClientRpcs.of({
      "clients.register": ({ metadata }) =>
        registrations.register(metadata).pipe(Effect.map(newClient), Effect.catchTags(refusals)),
      "clients.get": Effect.fn("ClientRpcs.get")(function* ({ client }) {
        const { metadata } = yield* registeredAs(client)

        return { client, metadata }
      }),
      "clients.replace": Effect.fn("ClientRpcs.replace")(function* ({ client, metadata }) {
        const registered = yield* registeredAs(client)
        const issued = yield* registrations
          .replace(registered, metadata)
          .pipe(Effect.catchTags(refusals))

        return newClient(issued)
      }),
      "clients.remove": ({ client }) =>
        Effect.mapError(registrations.remove(client), () => new ClientsUnavailable()),
    })
  }),
)
