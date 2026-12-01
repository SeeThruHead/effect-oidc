import { Effect, Schedule, Schema } from "effect"
import { Digest } from "effect/crypto"
import { Base64 } from "effect/encoding"
import { TestClock } from "effect/testing"
import type { Reply, Visitor } from "./Browser.ts"
import { callback, secret } from "./Provider.ts"

export const basic = (id: string, plain: string): Record<string, string> => ({
  authorization: `Basic ${btoa(`${id}:${plain}`)}`,
})

export const web = basic("web", secret)

export const authorizeUrl = (
  changes: Readonly<Record<string, string | undefined>> = {},
): string => {
  const parameters = Object.entries({
    client_id: "web",
    response_type: "code",
    scope: "openid",
    redirect_uri: callback,
    state: "the-state",
    ...changes,
  }).flatMap(([name, value]) => (value === undefined ? [] : [[name, value]]))

  return `/authorize?${new URLSearchParams(parameters).toString()}`
}

export const interactionOf = (reply: Reply): string => reply.location.pathname

export const signIn = Effect.fnUntraced(function* (
  visitor: Visitor,
  changes: Readonly<Record<string, string | undefined>> = {},
  username = "ada",
) {
  const asked = yield* visitor.get(authorizeUrl(changes))
  if (codeIn(asked) !== "") return asked

  return yield* visitor.post(`${interactionOf(asked)}/sign-in`, { username, password: "right" })
})

export const codeIn = (reply: Reply): string => reply.location.searchParams.get("code") ?? ""

export const Tokens = Schema.Struct({
  access_token: Schema.String,
  scope: Schema.String,
  id_token: Schema.optionalKey(Schema.String),
  refresh_token: Schema.optionalKey(Schema.String),
})

export const tokensIn = Schema.decodeUnknownEffect(Tokens)

export const exchange = (
  visitor: Visitor,
  code: string,
  changes: Readonly<Record<string, string>> = {},
  headers: Record<string, string> = web,
) =>
  visitor.post(
    "/token",
    { grant_type: "authorization_code", code, redirect_uri: callback, ...changes },
    headers,
  )

export const refresh = (
  visitor: Visitor,
  token: string,
  changes: Readonly<Record<string, string>> = {},
  headers: Record<string, string> = web,
) =>
  visitor.post("/token", { grant_type: "refresh_token", refresh_token: token, ...changes }, headers)

export const tokens = Effect.fnUntraced(function* (
  visitor: Visitor,
  changes: Readonly<Record<string, string | undefined>> = {},
) {
  const reply = yield* signIn(visitor, changes)
  const answered = yield* exchange(visitor, codeIn(reply))

  return yield* tokensIn(answered.json)
})

export const offline = { scope: "openid offline_access email", prompt: "consent" }

export const bearer = (token: string): Record<string, string> => ({
  authorization: `Bearer ${token}`,
})

const Claims = Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json))

export const claimsOf = (idToken: string | undefined) =>
  Schema.decodeEffect(Schema.StringFromBase64Url)((idToken ?? "").split(".")[1] ?? "").pipe(
    Effect.flatMap(Schema.decodeEffect(Claims)),
  )

export const consented = Effect.fnUntraced(function* (visitor: Visitor) {
  const asked = yield* signIn(visitor, { ...offline, nonce: "the-nonce" })
  const reply = yield* visitor.send(`${interactionOf(asked)}/consent`, {
    method: "POST",
    body: new URLSearchParams([
      ["scope", "openid"],
      ["scope", "offline_access"],
      ["scope", "email"],
    ]),
  })
  const answered = yield* exchange(visitor, codeIn(reply))

  return yield* tokensIn(answered.json)
})

export const sourceOf = Effect.fnUntraced(function* (script: string) {
  const digest = yield* Digest.Digest
  const bytes = yield* digest.digest(Digest.sha256, new TextEncoder().encode(script))

  return `'sha256-${Base64.encode(bytes)}'`
})

const tick = Effect.andThen(
  TestClock.adjust("30 seconds"),
  TestClock.withLive(Effect.sleep("2 millis")),
)

const settled = TestClock.withLive(Effect.sleep("50 millis"))

export const passTime = (minutes: number) =>
  Effect.andThen(Effect.replicateEffect(tick, minutes * 2, { discard: true }), settled)

export const eventually = <A, E, R>(look: Effect.Effect<A, E, R>, isThere: (found: A) => boolean) =>
  look.pipe(
    Effect.repeat({ until: isThere, schedule: Schedule.spaced("2 millis") }),
    Effect.timeout("5 seconds"),
    TestClock.withLive,
  )
