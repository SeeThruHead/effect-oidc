import { Data, Schema, type Effect, type Option } from "effect"
import type { AuthorizationRequest } from "../authorization/AuthorizationRequest.ts"
import type { Client } from "../client/Client.ts"
import * as Feature from "../feature/Feature.ts"
import type { SignIn } from "../grant/Grant.ts"
import type { BrowserToken } from "../identifier/Ids.ts"
import type { Session } from "../session/Sessions.ts"

export class HolderUnavailable extends Schema.TaggedError<
  HolderUnavailable,
  { readonly brand: unique symbol }
>()("HolderUnavailable", { cause: Schema.Defect() }) {}

export type Found = Data.TaggedEnum<{
  Taken: {
    readonly signIn: SignIn
    readonly isItsOwn: boolean
    readonly confirm: (session: Session) => Effect.Effect<boolean, HolderUnavailable>
  }
  Contested: {}
  Nothing: {}
}>

export const Found = Data.taggedEnum<Found>()

export type Taken = Data.TaggedEnum.Value<Found, "Taken">

export type Wanted = {
  readonly client: Client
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
  readonly take: (wanted: Wanted) => Effect.Effect<Found, HolderUnavailable>
  readonly drop: (browser: BrowserToken) => Effect.Effect<Option.Option<Session>, HolderUnavailable>
}

export const SignInHolders = Feature.slot<SignInHolder>("SignInHolders")
