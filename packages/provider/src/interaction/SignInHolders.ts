import { Schema, type Effect, type Option } from "effect"
import type { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import * as Feature from "../feature/Feature.ts"
import type { SignIn } from "../grant/Grant.ts"
import type { BrowserToken } from "../identifier/Ids.ts"
import type { Session } from "../session/Sessions.ts"

export class HolderUnavailable extends Schema.TaggedError<
  HolderUnavailable,
  { readonly brand: unique symbol }
>()("HolderUnavailable", { cause: Schema.Defect() }) {}

export type Taken = { readonly signIn: SignIn; readonly isItsOwn: boolean }

export type Wanted = {
  readonly browser: BrowserToken
  readonly request: AuthorizationRequest
  readonly session: Option.Option<Session>
}

export type SignInHolder = {
  readonly hold: (held: {
    readonly browser: BrowserToken
    readonly request: AuthorizationRequest
    readonly signIn: SignIn
  }) => Effect.Effect<void, HolderUnavailable>
  readonly take: (wanted: Wanted) => Effect.Effect<Option.Option<Taken>, HolderUnavailable>
  readonly drop: (browser: BrowserToken) => Effect.Effect<void, HolderUnavailable>
}

export const SignInHolders = Feature.slot<SignInHolder>("SignInHolders")
