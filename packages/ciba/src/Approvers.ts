import type { Client } from "@effect-oidc/core/Client"
import type { AccountId, Subject } from "@effect-oidc/core/Ids"
import { Context, Schema, type Effect, type Option } from "effect"

export class ApproversUnavailable extends Schema.TaggedError<
  ApproversUnavailable,
  { readonly brand: unique symbol }
>()("ApproversUnavailable", { cause: Schema.Defect() }) {}

export type Hint =
  | { readonly _tag: "Login"; readonly text: string }
  | { readonly _tag: "Subject"; readonly subject: Subject }

export class Approvers extends Context.Service<
  Approvers,
  {
    readonly find: (
      hint: Hint,
      client: Client,
    ) => Effect.Effect<Option.Option<AccountId>, ApproversUnavailable>
    readonly ask: (question: {
      readonly account: AccountId
      readonly client: Client
      readonly message: string | undefined
      readonly url: string
    }) => Effect.Effect<void, ApproversUnavailable>
  }
>()("@effect-oidc/ciba/Approvers") {}
