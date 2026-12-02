import { BunCrypto, BunServices } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import {
  ConfigProvider,
  Context,
  Effect,
  FileSystem,
  Layer,
  Logger,
  Queue,
  Ref,
  Schema,
} from "effect"
import { Digest, Kdf, Password } from "effect/crypto"
import { HttpRouter, HttpServer, HttpServerRequest, HttpServerResponse } from "effect/http"
import { WARNING } from "@effect-oidc/provider/http/ProxyWatch"
import * as Server from "../src/Server.ts"
import { Settings } from "../src/Settings.ts"

const issuer = "https://id.example"

const callback = "https://app.example/callback"

const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

const configFile = (passwordHash: string, database: string) => `
issuer: ${issuer}
database: ${database}
users:
  - username: ada
    password: "${passwordHash}"
    claims:
      email: ada@example.com
clients:
  - client_id: app
    client_secret_file: SECRET_FILE
    metadata:
      client_name: The app
      redirect_uris: [${callback}]
      scope: openid email offline_access
      grant_types: [authorization_code, refresh_token]
features:
  registration: true
`

const writeConfig = Effect.fnUntraced(function* (change: (text: string) => string) {
  const files = yield* FileSystem.FileSystem
  const passwords = yield* Password.Password
  const directory = yield* files.makeTempDirectoryScoped()
  const hash = yield* passwords.hash("right")
  const text = configFile(hash, `sqlite:${directory}/test.db`).replace(
    "SECRET_FILE",
    `${directory}/secret`,
  )

  yield* files.writeFileString(`${directory}/config.yaml`, change(text))
  yield* files.writeFileString(`${directory}/secret`, "the-secret\n")
  yield* files.writeFileString(
    `${directory}/wrapping-key`,
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\n",
  )

  return ConfigProvider.layer(
    ConfigProvider.fromUnknown({
      OIDC_CONFIG: `${directory}/config.yaml`,
      OIDC_WRAPPING_KEY_FILE: `${directory}/wrapping-key`,
    }),
  )
})

const Passwords = Password.layer({
  algorithm: Kdf.pbkdf2({ hash: Digest.sha256, iterations: 1000 }),
}).pipe(Layer.provide(BunCrypto.layer))

const settingsWith = (change: (text: string) => string) =>
  Settings.layer.pipe(
    Layer.provide(Layer.unwrap(writeConfig(change))),
    Layer.provide(Passwords),
    Layer.provide(BunServices.layer),
  )

type Fetch = (url: string, init?: RequestInit) => Effect.Effect<Response>

class App extends Context.Service<App, { readonly fetch: Fetch }>()(
  "@effect-oidc/server/test/App",
) {
  static readonly layer = Layer.effect(
    App,
    Effect.gen(function* () {
      const settings = yield* Settings
      const app = yield* HttpRouter.toHttpEffect(
        Server.layer.pipe(
          Layer.provide(Layer.succeed(Settings, settings)),
          Layer.provide(BunServices.layer),
          Layer.provide(HttpServer.layerServices),
        ),
      )

      const fetch: Fetch = (url, init) =>
        app.pipe(
          Effect.provideService(
            HttpServerRequest.HttpServerRequest,
            HttpServerRequest.fromWeb(new Request(new URL(url, issuer), init)),
          ),
          Effect.map((response) => HttpServerResponse.toWeb(response)),
          Effect.scoped,
          Effect.orDie,
        )

      return App.of({ fetch })
    }),
  ).pipe(Layer.provideMerge(settingsWith((text) => text)))
}

const cookieOf = (response: Response): string =>
  response.headers
    .getSetCookie()
    .map((each) => each.split(";")[0])
    .join("; ")

const form = (fields: Record<string, string>, headers: Record<string, string> = {}) => ({
  method: "POST",
  headers,
  body: new URLSearchParams(fields),
})

const authorize = `/authorize?${new URLSearchParams({
  client_id: "app",
  response_type: "code",
  scope: "openid email",
  redirect_uri: callback,
  code_challenge: challenge,
  code_challenge_method: "S256",
}).toString()}`

const SECRET = "canary-canary-canary-canary-canary-canary-1"

const loggedFor = Effect.fnUntraced(function* (path: string) {
  const settings = yield* Settings
  const logs = yield* Queue.unbounded<string>()
  const heard = Logger.make((options) => Queue.offerUnsafe(logs, Logger.formatJson.log(options)))
  const { handler } = HttpRouter.toWebHandler(
    Server.layer.pipe(
      Layer.provide(Layer.succeed(Settings, settings)),
      Layer.provide(BunServices.layer),
      Layer.provide(HttpServer.layerServices),
      Layer.provideMerge(Logger.layer([heard])),
    ),
  )
  yield* Effect.promise(() => handler(new Request(new URL(path, issuer))))
  const lines = yield* Queue.clear(logs)

  return lines.join("\n")
})

const healthWith = Effect.fnUntraced(function* (headers: Readonly<Record<string, string>>) {
  const { fetch } = yield* App
  const reply = yield* fetch("/healthz", { headers })

  return yield* Effect.promise(() => reply.text())
})

const decodeTokens = Schema.decodeUnknownEffect(Schema.Struct({ access_token: Schema.String }))

const start = Effect.gen(function* () {
  const { fetch } = yield* App
  const asked = yield* fetch(authorize)

  return {
    path: new URL(asked.headers.get("location") ?? "", issuer).pathname,
    cookie: cookieOf(asked),
  }
})

const signIn = Effect.fnUntraced(function* (password: string) {
  const { fetch } = yield* App
  const { cookie, path } = yield* start

  return yield* fetch(`${path}/sign-in`, form({ username: "ada", password }, { cookie }))
})

layer(App.layer)("the plain server", (test) => {
  test.effect("says on its health page that a proxy is in front that nobody trusts", () =>
    Effect.gen(function* () {
      const before = yield* healthWith({})
      const after = yield* healthWith({ "x-forwarded-for": "192.0.2.1" })

      assert.strictEqual(before, "ok")
      assert.strictEqual(after, `ok\n${WARNING}`)
    }),
  )

  test.effect.each([
    [`/interaction/${SECRET}`, "/interaction/REDACTED"],
    [`/logout/${SECRET}`, "/logout/REDACTED"],
    [`/nothing/${SECRET}`, "/REDACTED"],
    [`/authorize?state=${SECRET}`, "/authorize"],
  ] as const)(
    "writes down nothing secret of %s",
    Effect.fnUntraced(function* ([path, written]) {
      const logged = yield* loggedFor(path)

      assert.include(logged, `"${written}"`)
      assert.notInclude(logged, SECRET)
    }),
  )

  test.effect("signs a configured user in to a configured app, without asking for consent", () =>
    Effect.gen(function* () {
      const { fetch } = yield* App
      const reply = yield* signIn("right")
      const location = new URL(reply.headers.get("location") ?? "")
      const answered = yield* fetch(
        "/token",
        form(
          {
            grant_type: "authorization_code",
            code: location.searchParams.get("code") ?? "",
            redirect_uri: callback,
            code_verifier: verifier,
          },
          { authorization: `Basic ${btoa("app:the-secret")}` },
        ),
      )
      const { access_token } = yield* Effect.flatMap(
        Effect.promise(() => answered.json()),
        decodeTokens,
      )
      const info = yield* fetch("/userinfo", {
        headers: { authorization: `Bearer ${access_token}` },
      })
      const claims = yield* Effect.promise(() => info.json())

      assert.deepStrictEqual(claims, { sub: "ada", email: "ada@example.com" })
    }),
  )

  test.effect("refuses a wrong password, and then every password for a while", () =>
    Effect.gen(function* () {
      const tried = yield* Ref.make(0)
      yield* Effect.forEach(Array.from({ length: 10 }), () =>
        Effect.andThen(
          Ref.update(tried, (count) => count + 1),
          signIn("wrong"),
        ),
      )
      const locked = yield* signIn("right")

      assert.strictEqual(locked.status, 401)
    }),
  )

  test.effect("says it is healthy", () =>
    Effect.gen(function* () {
      const { fetch } = yield* App
      const reply = yield* fetch("/healthz")

      assert.strictEqual(reply.status, 200)
    }),
  )
})

const buildFailure = (change: (text: string) => string) =>
  Effect.flip(
    Effect.scoped(
      Layer.build(
        Layer.effectDiscard(HttpRouter.toHttpEffect(Server.layer)).pipe(
          Layer.provide(settingsWith(change)),
          Layer.provide(BunServices.layer),
          Layer.provide(HttpServer.layerServices),
        ),
      ),
    ),
  )

describe("settings that cannot be used", () => {
  it.live.each([
    ["an issuer with a slash", (text: string) => text.replace(issuer, `${issuer}/`)],
    ["YAML that is not YAML", () => "issuer: ["],
    ["a network that is not one", (text: string) => `${text}\nallowed_networks: [lan]\n`],
    ["another database", (text: string) => text.replace("sqlite:", "oracle:")],
    ["an issuer without https", (text: string) => text.replace("https://id", "http://id")],
    [
      "a redirect URI with a wildcard",
      (text: string) => text.replace("app.example/c", "*.example/c"),
    ],
    ["a client with a bad redirect URI", (text: string) => text.replace(callback, "/relative")],
  ] as const)("%s stop the server at the start", ([, change]) =>
    Effect.map(buildFailure(change), (error) => assert.include(String(error), "SettingsInvalid")),
  )
})
