import { Effect, Option } from "effect"
import { Endpoints, Metadata, type Call } from "../endpoint/Endpoint.ts"
import type { Slot } from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"

export const entry = Effect.fnUntraced(function* <A>(slot: Slot<A>, name: string) {
  const view = yield* Features.view(slot)
  const found = yield* view.find(name)

  return Option.getOrThrow(found)
})

export const names = <A>(slot: Slot<A>) => Effect.flatMap(Features.view(slot), (view) => view.names)

export const answerOf = Effect.fnUntraced(function* (endpoint: string, call: Call) {
  const { handle } = yield* entry(Endpoints, endpoint)

  return yield* handle(call)
})

export const replyOf = (endpoint: string, call: Call) =>
  Effect.map(answerOf(endpoint, call), ({ reply }) => reply)

export const announced = (name: string) => Effect.flatten(entry(Metadata, name))
