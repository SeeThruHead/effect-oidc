import { Effect } from "effect"
import type { Page } from "playwright"
import { act, origin } from "./Running.ts"

export const CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

export const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

export const press = (page: Page, name: string) =>
  act(() => page.getByRole("button", { name, exact: true }).click())

export const visit = (page: Page, path: string) => act(() => page.goto(`${origin}${path}`))

export const arriveAt = (page: Page, path: string) => act(() => page.waitForURL(`${origin}${path}`))

export const fill = (page: Page, label: string, value: string) =>
  act(() => page.getByLabel(label, { exact: true }).fill(value))

export const signInWithPassword = Effect.fnUntraced(function* (
  page: Page,
  username: string,
  password: string,
) {
  yield* fill(page, "Username", username)
  yield* fill(page, "Password", password)
  yield* press(page, "Sign in with a password")
})
