import { BunServices } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Context, Effect, Layer, Option, Redacted, Schema } from "effect"
import { HttpRouter, HttpServer } from "effect/http"
import { TestClock } from "effect/testing"
import { ApiKeyName, ApiKeys } from "../src/account/ApiKeys.ts"
import { actions } from "../src/api/Actions.ts"
import { toolActions } from "../src/api/McpTools.ts"
import { document } from "../src/api/OpenApiDocument.ts"
import * as Server from "../src/app/Server.ts"
import { Settings } from "../src/app/Settings.ts"
import type { User } from "../src/users/User.ts"
import { profile } from "./Domain.ts"
import * as Product from "./Product.ts"

type Answer = { readonly status: number; readonly body: Schema.Json; readonly session: string }

const decodeBody = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Json))

const jsonOf = (text: string): Schema.Json =>
  Option.getOrElse(
    decodeBody(
      text
        .split("\n")
        .find((line) => line.startsWith("data: "))
        ?.slice(6) ?? text,
    ),
    () => text,
  )

class Site extends Context.Service<
  Site,
  { readonly send: (path: string, init: RequestInit) => Effect.Effect<Answer> }
>()("@effect-oidc/product/test/Site") {
  static readonly layer = Layer.effect(
    Site,
    Effect.gen(function* () {
      const settings = yield* Settings
      const { handler } = HttpRouter.toWebHandler(
        Server.layer.pipe(
          Layer.provide(Layer.succeed(Settings, settings)),
          Layer.provide(BunServices.layer),
          Layer.provide(HttpServer.layerServices),
        ),
        { disableLogger: true },
      )

      return Site.of({
        send: Effect.fnUntraced(function* (path, init) {
          const response = yield* Effect.promise(() =>
            handler(new Request(`${Product.origin}${path}`, init)),
          )
          const text = yield* Effect.promise(() => response.text())

          return {
            status: response.status,
            body: jsonOf(text),
            session: response.headers.get("mcp-session-id") ?? "",
          }
        }),
      })
    }),
  )
}

const keyFor = Effect.fnUntraced(function* (user: User) {
  const keys = yield* ApiKeys
  const key = yield* keys.make(user.id, ApiKeyName.make("test"), Option.none())

  return { authorization: `Bearer ${Redacted.value(key)}` }
})

const post = Effect.fnUntraced(function* (
  path: string,
  body: Schema.Json,
  headers: Readonly<Record<string, string>>,
) {
  const site = yield* Site

  return yield* site.send(path, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  })
})

const tests = (changes: Readonly<Record<string, string>>) =>
  Site.layer.pipe(Layer.provideMerge(Product.layerWith(changes)))

layer(tests({}))("the JSON routes", (test) => {
  test.effect("do what the actions do, for whoever the key belongs to", () =>
    Effect.gen(function* () {
      const { user: admin } = yield* Product.person("boss", { admin: true })
      const { user: plain } = yield* Product.person("plain")
      const asAdmin = yield* keyFor(admin)
      const asPlain = yield* keyFor(plain)
      const made = yield* post("/api/v1/groups/create", { name: "crew", claims: {} }, asAdmin)
      const listed = yield* post("/api/v1/groups/list", {}, asAdmin)
      const renamed = yield* post("/api/v1/me/rename", { firstName: "A", lastName: "B" }, asPlain)
      const signedOut = yield* post("/api/v1/users/signOut", { id: plain.id }, asAdmin)

      assert.strictEqual(made.status, 200)
      assert.deepStrictEqual(listed, { status: 200, body: [made.body], session: "" })
      assert.deepInclude(renamed.body, { firstName: "A", id: plain.id })
      assert.strictEqual(signedOut.status, 204)
    }),
  )

  test.effect("refuse who may not, what is wrong, and what is not JSON", () =>
    Effect.gen(function* () {
      const site = yield* Site
      const { user: admin } = yield* Product.person("boss2", { admin: true })
      const { user: plain } = yield* Product.person("plain2")
      const asAdmin = yield* keyFor(admin)
      const asPlain = yield* keyFor(plain)
      const nobody = yield* post("/api/v1/me/get", {}, { origin: Product.origin })
      const notAdmin = yield* post("/api/v1/users/list", {}, asPlain)
      const wrong = yield* post("/api/v1/groups/create", { name: 1 }, asAdmin)
      const taken = yield* post("/api/v1/users/create", { profile: profile("boss2") }, asAdmin)
      const broken = yield* site.send("/api/v1/groups/create", {
        method: "POST",
        headers: { "content-type": "application/json", ...asAdmin },
        body: "{",
      })
      const form = yield* site.send("/api/v1/groups/create", {
        method: "POST",
        headers: { "content-type": "text/plain", ...asAdmin },
        body: "{}",
      })

      assert.deepStrictEqual(
        [nobody, notAdmin, wrong, taken, broken, form].map(({ status }) => status),
        [401, 403, 400, 400, 400, 400],
      )
      assert.deepStrictEqual(taken.body, {
        error: "Refused",
        reason: "that username or email belongs to someone else",
      })
    }),
  )

  test.effect("do not take a session from another site", () =>
    Effect.gen(function* () {
      const { user } = yield* Product.person("lured", { admin: true })
      const away = yield* TestClock.withLive(Product.headersFor(user, "https://evil.example"))
      const home = yield* TestClock.withLive(Product.headersFor(user))
      const lured = yield* post("/api/v1/users/list", {}, { ...away.headers })
      const own = yield* post("/api/v1/users/list", {}, { ...home.headers })

      assert.deepStrictEqual([lured.status, own.status], [403, 200])
    }),
  )

  test.effect("are described, and there is no MCP unless it is turned on", () =>
    Effect.gen(function* () {
      const site = yield* Site
      const described = yield* site.send("/api/openapi.json", {})
      const mcp = yield* post("/api/mcp", {}, {})

      assert.deepStrictEqual(described.body, jsonOf(JSON.stringify(document)))
      assert.strictEqual(mcp.status, 404)
    }),
  )
})

describe("the description", () => {
  it("has every action", () => {
    assert.sameMembers(
      Object.keys(document.paths),
      actions.map(({ path }) => path),
    )
  })
})

const rpc = (id: number, method: string, params: Schema.Json) => ({
  jsonrpc: "2.0",
  id,
  method,
  params,
})

const connect = Effect.fnUntraced(function* (key: Readonly<Record<string, string>>) {
  const accept = { accept: "application/json, text/event-stream" }
  const opened = yield* post(
    "/api/mcp",
    rpc(1, "initialize", {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "test", version: "1" },
    }),
    { ...accept, ...key },
  )
  const headers = {
    ...accept,
    ...key,
    "mcp-session-id": opened.session,
    "mcp-protocol-version": "2025-11-25",
  }
  yield* post("/api/mcp", { jsonrpc: "2.0", method: "notifications/initialized" }, headers)

  return (method: string, params: Schema.Json) => post("/api/mcp", rpc(2, method, params), headers)
})

const ToolList = Schema.Struct({
  result: Schema.Struct({
    tools: Schema.Array(
      Schema.Struct({
        name: Schema.String,
        annotations: Schema.Struct({ readOnlyHint: Schema.Boolean }),
      }),
    ),
  }),
})

const decodeTools = Schema.decodeUnknownEffect(ToolList)

const Called = Schema.Struct({
  result: Schema.Struct({
    isError: Schema.optionalKey(Schema.Boolean),
    content: Schema.Array(Schema.Struct({ text: Schema.String })),
  }),
})

const decodeCalled = Schema.decodeUnknownEffect(Called)

layer(tests({ OIDC_MCP: "true" }))("the MCP server", (test) => {
  test.effect("offers every action but those that hand out a secret", () =>
    Effect.gen(function* () {
      const { user } = yield* Product.person("tooled", { admin: true })
      const key = yield* keyFor(user)
      const ask = yield* connect(key)
      const { result } = yield* Effect.flatMap(ask("tools/list", {}), ({ body }) =>
        decodeTools(body),
      )
      const names = result.tools.map(({ name }) => name)
      const reading = result.tools.filter(({ annotations }) => annotations.readOnlyHint)

      assert.sameMembers(
        names,
        toolActions.map(({ tool }) => tool),
      )
      assert.notInclude(names, "users_link")
      assert.notInclude(names, "me_createKey")
      assert.notInclude(names, "clients_newSecret")
      assert.isTrue(
        reading.every(({ name }) => /list|get|audit|apps|keys|sessions|Claims$/.test(name)),
      )
    }),
  )

  test.effect("acts as whoever the key belongs to, and as nobody with a cookie", () =>
    Effect.gen(function* () {
      const { user: admin } = yield* Product.person("tooled2", { admin: true })
      const { user: plain } = yield* Product.person("plain3")
      const cookie = yield* TestClock.withLive(Product.headersFor(admin))
      const asAdmin = yield* Effect.flatMap(keyFor(admin), connect)
      const asPlain = yield* Effect.flatMap(keyFor(plain), connect)
      const withCookie = yield* connect({
        cookie: cookie.headers["cookie"] ?? "",
        "sec-fetch-site": "same-origin",
      })
      const call = (ask: typeof asAdmin, name: string, input: Schema.Json) =>
        Effect.flatMap(ask("tools/call", { name, arguments: input }), ({ body }) =>
          decodeCalled(body),
        )
      const made = yield* call(asAdmin, "groups_create", { name: "made by tool", claims: {} })
      const listed = yield* call(asAdmin, "groups_list", {})
      const refused = yield* call(asPlain, "users_list", {})
      const wrong = yield* call(asAdmin, "groups_create", { name: 1 })
      const unknown = yield* call(withCookie, "users_list", {})

      assert.include(made.result.content[0]?.text, "made by tool")
      assert.include(listed.result.content[0]?.text, "made by tool")
      assert.deepStrictEqual(
        [refused, wrong, unknown].map(({ result }) => result.isError),
        [true, true, true],
      )
    }),
  )
})
