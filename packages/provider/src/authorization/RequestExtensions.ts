import { Array, Context, Effect, Layer, Option, Schema } from "effect"
import type { Client } from "../client/Client.ts"
import type { Scope } from "../identifier/Ids.ts"
import type {
  InvalidAuthorizationDetails,
  InvalidRequest,
  InvalidScope,
  InvalidTarget,
  ServerError,
} from "../endpoint/OAuthError.ts"
import type { Parameters } from "../endpoint/Parameters.ts"
import * as Feature from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"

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

export const ExtensionKinds = Feature.slot<RequestExtension>("RequestExtensions")

export const extensionEntry = (kind: RequestExtension): Feature.Feature =>
  ExtensionKinds.entry(kind.name, kind)

export class RequestExtensions extends Context.Service<
  RequestExtensions,
  {
    readonly read: (request: ExtensionRequest) => Effect.Effect<Extensions, ExtensionError>
    readonly asksEveryTime: (extensions: Extensions | undefined) => Effect.Effect<boolean>
    readonly describe: (extensions: Extensions | undefined) => Effect.Effect<ReadonlyArray<string>>
  }
>()("@effect-oidc/provider/authorization/RequestExtensions") {
  static readonly layer = Layer.effect(
    RequestExtensions,
    Effect.gen(function* () {
      const kinds = yield* Features.view(ExtensionKinds)

      const read = Effect.fn("RequestExtensions.read")(function* (request: ExtensionRequest) {
        const all = yield* kinds.all
        const values = yield* Effect.forEach(
          all,
          Effect.fnUntraced(function* ({ name, read: readOne }) {
            const value = yield* readOne(request)

            return Option.map(value, (present) => [name, present] as const)
          }),
        )

        return Object.fromEntries(Array.getSomes(values))
      })

      const presentIn = (extensions: Extensions = {}) =>
        Effect.map(
          kinds.all,
          Array.flatMap((each) =>
            Option.match(Option.fromUndefinedOr(extensions[each.name]), {
              onNone: () => [],
              onSome: (value) => [{ extension: each, value }],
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
        read,
        asksEveryTime,
        describe,
      })
    }),
  )
}
