import { Context, Effect, Layer, Schema } from "effect"
import type { Client } from "../client/Client.ts"
import { Subject, type AccountId } from "../identifier/Ids.ts"

export class SubjectsUnavailable extends Schema.TaggedError<
  SubjectsUnavailable,
  { readonly brand: unique symbol }
>()("SubjectsUnavailable", { cause: Schema.Defect() }) {}

export class Subjects extends Context.Service<
  Subjects,
  {
    readonly types: ReadonlyArray<string>
    readonly of: (client: Client, account: AccountId) => Effect.Effect<Subject, SubjectsUnavailable>
  }
>()("@effect-oidc/provider/account/Subjects") {
  static readonly layerPublic = Layer.succeed(
    Subjects,
    Subjects.of({
      types: ["public"],
      of: (_client, account) => Effect.succeed(Subject.make(account)),
    }),
  )
}
