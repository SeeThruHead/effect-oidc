import { Array, Context, Effect, Layer, Option, Schema } from "effect"
import type { Client } from "./Client.ts"
import type { Scope } from "./Ids.ts"
import type {
  InvalidAuthorizationDetails,
  InvalidRequest,
  InvalidScope,
  InvalidTarget,
  ServerError,
} from "./OAuthError.ts"
import type { Parameters } from "./Parameters.ts"
import * as Registry from "./Registry.ts"

export const Extensions = Schema.Record(Schema.String, Schema.Json)
export type Extensions = typeof Extensions.Type

export type ExtensionError =
  | InvalidAuthorizationDetails
  | InvalidRequest
  | InvalidScope
  | InvalidTarget
  | ServerError

export type ExtensionRequest = {
  readonly client: Client
  readonly parameters: Parameters
  readonly scopes: ReadonlyArray<Scope>
}

export type RequestExtension = {
  readonly name: string
  readonly asksEveryTime: boolean
  readonly describe: (value: Schema.Json) => ReadonlyArray<string>
  readonly read: (
    request: ExtensionRequest,
  ) => Effect.Effect<Option.Option<Schema.Json>, ExtensionError>
}

export class RequestExtensions extends Context.Service<
  RequestExtensions,
  {
    readonly add: (extension: RequestExtension) => Effect.Effect<void>
    readonly read: (request: ExtensionRequest) => Effect.Effect<Extensions, ExtensionError>
    readonly asksEveryTime: (extensions: Extensions | undefined) => Effect.Effect<boolean>
    readonly describe: (extensions: Extensions | undefined) => Effect.Effect<ReadonlyArray<string>>
  }
>()("@effect-oidc/core/RequestExtensions") {
  static readonly layer = Layer.effect(
    RequestExtensions,
    Effect.gen(function* () {
      const registry = yield* Registry.make<RequestExtension>("RequestExtensions")

      const read = Effect.fn("RequestExtensions.read")(function* (request: ExtensionRequest) {
        const all = yield* registry.all
        const values = yield* Effect.forEach(
          all,
          Effect.fnUntraced(function* (extension) {
            const value = yield* extension.read(request)

            return Option.map(value, (present) => [extension.name, present] as const)
          }),
        )

        return Object.fromEntries(Array.getSomes(values))
      })

      const presentIn = (extensions: Extensions = {}) =>
        Effect.map(
          registry.all,
          Array.flatMap((extension) =>
            Option.match(Option.fromUndefinedOr(extensions[extension.name]), {
              onNone: () => [],
              onSome: (value) => [{ extension, value }],
            }),
          ),
        )

      const asksEveryTime = (extensions: Extensions | undefined) =>
        Effect.map(presentIn(extensions), (present) =>
          present.some(({ extension }) => extension.asksEveryTime),
        )

      const describe = (extensions: Extensions | undefined) =>
        Effect.map(presentIn(extensions), (present) =>
          present.flatMap(({ extension, value }) => extension.describe(value)),
        )

      return RequestExtensions.of({
        add: (extension) => registry.add(extension.name, extension),
        read,
        asksEveryTime,
        describe,
      })
    }),
  )
}
