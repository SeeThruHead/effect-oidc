import { Effect, Schema } from "effect"
import { FetchHttpClient, HttpClient, HttpClientRequest } from "effect/http"
import type { Page } from "playwright"
import { arriveAt, fill, press } from "./Pages.ts"
import { act, origin, Running } from "./Running.ts"

const Made = Schema.Struct({ id: Schema.String })

export const asAdmin = Effect.fnUntraced(function* (action: string, input: Schema.Json) {
  const { adminToken } = yield* Running
  const token = yield* adminToken
  const reply = yield* HttpClientRequest.post(`${origin}/api/v1/${action}`).pipe(
    HttpClientRequest.bearerToken(token),
    HttpClientRequest.bodyJsonUnsafe(input),
    HttpClient.execute,
  )

  return yield* reply.json
}, Effect.provide(FetchHttpClient.layer))

export const profile = (username: string, disabled = false) => ({
  username,
  emailVerified: false,
  firstName: "A",
  lastName: "B",
  admin: false,
  disabled,
  groups: [],
  claims: {},
})

export const newPage = Effect.gen(function* () {
  const { newPerson } = yield* Running
  const context = yield* newPerson

  return yield* act(() => context.newPage())
})

export const setPassword = Effect.fnUntraced(function* (
  page: Page,
  password: string,
  button: string,
) {
  yield* fill(page, "New password, at least 12 characters", password)
  yield* press(page, button)
  yield* act(() => page.getByRole("button", { name: "Change the password" }).waitFor())
})

export const CHANGE = "Change the password"

export const withPassword = Effect.fnUntraced(function* (
  username: string,
  password: string,
  more: Readonly<Record<string, string>> = {},
) {
  const { id } = yield* Effect.flatMap(
    asAdmin("users/create", { profile: { ...profile(username), ...more } }),
    Schema.decodeUnknownEffect(Made),
  )
  const link = yield* Effect.flatMap(
    asAdmin("users/link", { id }),
    Schema.decodeUnknownEffect(Schema.String),
  )
  const page = yield* newPage
  yield* act(() => page.goto(link))
  yield* press(page, "Continue")
  yield* arriveAt(page, "/account")
  yield* setPassword(page, password, "Set a password")

  return { id, page }
})
