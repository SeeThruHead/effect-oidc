import { Context, Effect, Layer } from "effect"
import type { Client } from "./Client.ts"
import { Subject, type AccountId } from "./Ids.ts"

export class Subjects extends Context.Service<
  Subjects,
  {
    readonly types: ReadonlyArray<string>
    readonly of: (client: Client, account: AccountId) => Effect.Effect<Subject>
  }
>()("@effect-oidc/core/Subjects") {
  static readonly layerPublic = Layer.succeed(
    Subjects,
    Subjects.of({
      types: ["public"],
      of: (_client, account) => Effect.succeed(Subject.make(account)),
    }),
  )
}
