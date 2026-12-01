import { WebUrl } from "../identifier/Uris.ts"
import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import { Connector } from "./Connector.ts"
import { isPublic } from "./Networks.ts"
import { Outgoing, type Options } from "./Outgoing.ts"
import { BunHttpServer } from "@effect/platform-bun"
import { assert, describe, it as plain, layer } from "@effect/vitest"
import { Array, Context, Effect, Layer, Option, Ref } from "effect"
import {
  FetchHttpClient,
  HttpClient,
  HttpClientRequest,
  HttpClientResponse,
  HttpRouter,
  HttpServer,
  HttpServerRequest,
  HttpServerResponse,
} from "effect/http"
import { Dns, IpNetwork, NetAddress } from "effect/net"
import { Authority } from "@effect-oidc/x509/testing/Authority"

const ip = NetAddress.ipFromStringUnsafe

const network = IpNetwork.fromStringUnsafe

const loopback = [network("127.0.0.0/8")]

const zone: Readonly<Record<string, Array.NonEmptyReadonlyArray<string>>> = {
  "public.example": ["8.8.8.8"],
  "local.public.example": ["8.8.8.8"],
  "six.example": ["2606:4700::1111"],
  "inside.example": ["10.0.0.7"],
  "mixed.example": ["8.8.8.8", "127.0.0.1"],
  "mapped.example": ["::ffff:169.254.169.254"],
  "good.test": ["127.0.0.1"],
  "other.test": ["127.0.0.1"],
}

const Zone = Layer.succeed(
  Dns.Dns,
  Dns.make({
    lookup: (host) =>
      Option.match(Option.fromUndefinedOr(zone[host]), {
        onNone: () =>
          Effect.fail(new Dns.DnsError({ reason: "NotFound", method: "lookup", hostname: host })),
        onSome: (addresses) => Effect.succeed(addresses.map(ip)),
      }),
  }),
)

class Reached extends Context.Service<Reached, Ref.Ref<ReadonlyArray<string>>>()(
  "@effect-oidc/provider/outgoing/test/Reached",
) {
  static readonly layer = Layer.effect(Reached, Ref.make<ReadonlyArray<string>>([]))
}

const Noting = Layer.effect(
  Connector,
  Effect.map(Reached, (reached) =>
    Connector.of({
      connect: ({ address, request }) =>
        Effect.as(
          Ref.update(reached, (all) => [
            ...all,
            NetAddress.formatIp(address),
            ...["traceparent", "b3"].filter((name) => request.headers[name] !== undefined),
          ]),
          HttpClientResponse.fromWeb(request, new Response("")),
        ),
    }),
  ),
)

const notingWith = (options?: Options) =>
  Outgoing.layer(options).pipe(
    Layer.provide(Noting),
    Layer.provideMerge(Reached.layer),
    Layer.provide(Zone),
  )

const tried = Effect.fnUntraced(function* (url: string) {
  const { client } = yield* Outgoing
  const reached = yield* Reached
  yield* Ref.set(reached, [])
  const isAnswered = yield* client
    .execute(HttpClientRequest.get(url))
    .pipe(Effect.isSuccess, Effect.withSpan("caller"))
  const addresses = yield* Ref.get(reached)

  return { isAnswered, addresses }
})

layer(Outgoing.layerClient.pipe(Layer.provideMerge(notingWith())))("an HTTP client", (it) => {
  it.effect("made of it is guarded too", () =>
    Effect.gen(function* () {
      const client = yield* HttpClient.HttpClient
      const outside = yield* Effect.isSuccess(client.get("https://public.example/a"))
      const inside = yield* Effect.isSuccess(client.get("https://inside.example/a"))

      assert.deepStrictEqual([outside, inside], [true, false])
    }),
  )
})

layer(notingWith())("an address an app names", (it) => {
  it.effect.each([
    ["https://public.example/a", "8.8.8.8"],
    ["https://local.public.example/a", "8.8.8.8"],
    ["https://six.example/a", "2606:4700::1111"],
    ["https://1.1.1.1/a", "1.1.1.1"],
    ["https://[2606:4700::1]/a", "2606:4700::1"],
  ] as const)(
    "is called when it is %s",
    Effect.fn(function* ([url, address]) {
      const { mayName } = yield* Outgoing
      const call = yield* tried(url)

      assert.isTrue(mayName(new URL(url)))
      assert.deepStrictEqual(call, { isAnswered: true, addresses: [address] })
    }),
  )

  it.effect.each([
    "https://inside.example/a",
    "https://mixed.example/a",
    "https://mapped.example/a",
    "https://nowhere.example/a",
  ])(
    "is not called when its name leads inside, or nowhere: %s",
    Effect.fn(function* (url) {
      const call = yield* tried(url)

      assert.deepStrictEqual(call, { isAnswered: false, addresses: [] })
    }),
  )

  it.effect.each([
    "http://public.example/a",
    "https://127.0.0.1/a",
    "https://0x7f.1/a",
    "https://169.254.169.254/latest",
    "https://192.168.0.1/a",
    "https://[::1]/a",
    "https://[fd00::1]/a",
    "https://[::ffff:10.0.0.1]/a",
    "https://localhost/a",
    "https://nas.local/a",
    "https://db.internal./a",
    "wss://public.example/a",
    "ftp://public.example/a",
  ])(
    "is not taken at all when it is %s",
    Effect.fn(function* (url) {
      const { mayName } = yield* Outgoing
      const call = yield* tried(url)

      assert.isFalse(mayName(new URL(url)))
      assert.deepStrictEqual(call, { isAnswered: false, addresses: [] })
    }),
  )
})

layer(notingWith({ allowed: [network("10.0.0.0/8")] }))("a network that is allowed", (it) => {
  it.effect("is called, without TLS too, and nothing else inside is", () =>
    Effect.gen(function* () {
      const { mayName } = yield* Outgoing
      const secure = yield* tried("https://inside.example/a")
      const bare = yield* tried("http://inside.example/a")
      const outside = yield* tried("https://public.example/a")
      const bareOutside = yield* tried("http://public.example/a")
      const loop = yield* tried("https://127.0.0.1/a")
      const named = ["http://inside.example/a", "https://nas.local/a", "http://10.1.1.1/a"]

      const spoken = yield* tried("ws://inside.example/a")

      assert.deepStrictEqual(spoken, { isAnswered: false, addresses: [] })
      assert.deepStrictEqual(secure.addresses, ["10.0.0.7"])
      assert.deepStrictEqual(bare.addresses, ["10.0.0.7"])
      assert.isTrue(outside.isAnswered)
      assert.isFalse(bareOutside.isAnswered)
      assert.isFalse(loop.isAnswered)
      assert.isTrue(named.every((url) => mayName(new URL(url))))
      assert.isFalse(mayName(new URL("http://127.0.0.1/a")))
    }),
  )
})

describe("a connection to the address that was checked", () => {
  plain.effect.each([
    ["https://six.example/a?b=1", "2606:4700::1111", "https://[2606:4700::1111]/a?b=1"],
    ["https://public.example:8443/a", "8.8.8.8", "https://8.8.8.8:8443/a"],
  ] as const)(
    "for %s keeps the rest of the URL, and the name",
    Effect.fn(function* ([url, address, expected]) {
      const asked = yield* Ref.make<ReadonlyArray<string>>([])
      const http = HttpClient.make((request, reached) =>
        Effect.as(
          Ref.set(asked, [reached.href, request.headers["host"] ?? ""]),
          HttpClientResponse.fromWeb(request, new Response("")),
        ),
      )
      const call = Effect.flatMap(Connector, ({ connect }) =>
        connect({ request: HttpClientRequest.get(url), url: new URL(url), address: ip(address) }),
      )
      yield* call.pipe(
        Effect.provide(Connector.layerBun),
        Effect.provideService(HttpClient.HttpClient, http),
      )
      const reached = yield* Ref.get(asked)

      assert.deepStrictEqual(reached, [expected, new URL(url).host])
    }),
  )
})

describe("a public address", () => {
  plain.each(["8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700::1", "2a00::1"])(
    "is %s",
    (text) => {
      assert.isTrue(isPublic(ip(text)))
    },
  )

  plain.each([
    "0.0.0.0",
    "100.64.0.1",
    "172.16.0.1",
    "198.18.0.1",
    "224.0.0.1",
    "255.255.255.255",
    "::",
    "fe80::1",
    "ff02::1",
    "64:ff9b::a00:1",
    "2001:db8::1",
    "2002:a00:1::1",
  ])("is not %s", (text) => {
    assert.isFalse(isPublic(ip(text)))
  })
})

class Visits extends Context.Service<Visits, Ref.Ref<ReadonlyArray<string>>>()(
  "@effect-oidc/provider/outgoing/test/Visits",
) {
  static readonly layer = Layer.effect(Visits, Ref.make<ReadonlyArray<string>>([]))
}

const Routes = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const visits = yield* Visits
    const visited = Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      const { host = "" } = request.headers
      yield* Ref.update(visits, (all) => [...all, `${host.split(":")[0]}${request.url}`])
    })

    yield* router.add(
      "*",
      "/moved",
      Effect.as(visited, HttpServerResponse.redirect("/inside", { status: 307 })),
    )
    yield* router.add("*", "/inside", Effect.as(visited, HttpServerResponse.text("kept inside")))
  }),
)

const servedWith = (tls?: { readonly cert: string; readonly key: string }) =>
  HttpRouter.serve(Routes, { disableLogger: true, disableListenLog: true }).pipe(
    Layer.provideMerge(
      BunHttpServer.layer({
        port: 0,
        hostname: "127.0.0.1",
        ...(tls === undefined ? {} : { tls }),
      }),
    ),
    Layer.provideMerge(Visits.layer),
  )

const Reaching = ClientDocuments.layer.pipe(
  Layer.provideMerge(Outgoing.layer({ allowed: loopback })),
  Layer.provide(Connector.layerBun),
  Layer.provide(FetchHttpClient.layer),
  Layer.provide(Zone),
)

const urlAt = (origin: string, path: string) =>
  Effect.map(
    HttpServer.HttpServer,
    ({ address }) => `${origin}:${new URL(HttpServer.formatAddress(address)).port}${path}`,
  )

const textAt = Effect.fnUntraced(function* (url: string) {
  const { client } = yield* Outgoing
  const response = yield* client.execute(HttpClientRequest.get(url))

  return yield* response.text
})

layer(Reaching.pipe(Layer.provideMerge(servedWith())))("a real server", (it) => {
  it.effect("is called by the name it has, and not where it sends us on to", () =>
    Effect.gen(function* () {
      const visits = yield* Visits
      const documents = yield* ClientDocuments
      const moved = yield* urlAt("http://good.test", "/moved?a=1")
      const inside = yield* urlAt("http://127.0.0.1", "/inside#b")
      const loop = yield* urlAt("http://127.0.0.1", "/moved")
      const isMoved = yield* Effect.isFailure(textAt(moved))
      const isRead = yield* Effect.isSuccess(documents.text(WebUrl.make(loop)))
      const text = yield* documents.text(WebUrl.make(inside))
      const all = yield* Ref.get(visits)

      assert.isTrue(isMoved)
      assert.isFalse(isRead)
      assert.strictEqual(text, "kept inside")
      assert.deepStrictEqual(all, ["good.test/moved?a=1", "127.0.0.1/moved", "127.0.0.1/inside"])
    }),
  )

  it.effect("is told nothing where it sends us on to, whatever the app set for fetch", () =>
    Effect.gen(function* () {
      const visits = yield* Visits
      const { client } = yield* Outgoing
      yield* Ref.set(visits, [])
      const moved = yield* urlAt("http://good.test", "/moved")
      const error = yield* client
        .execute(HttpClientRequest.post(moved).pipe(HttpClientRequest.bearerToken("secret")))
        .pipe(
          Effect.provideService(FetchHttpClient.RequestInit, { redirect: "follow" }),
          Effect.flip,
        )
      const all = yield* Ref.get(visits)

      assert.strictEqual(error.response?.status, 307)
      assert.deepStrictEqual(all, ["good.test/moved"])
    }),
  )
})

const Secured = Layer.unwrap(Effect.map(Authority, servedWith)).pipe(
  Layer.provideMerge(Authority.layerFor("good.test")),
)

layer(Reaching.pipe(Layer.provideMerge(Secured)))("a real server with a certificate", (it) => {
  it.effect("is called by its address, and must hold a certificate for its name", () =>
    Effect.gen(function* () {
      const { cert } = yield* Authority
      const trusted: BunFetchRequestInit = { tls: { ca: cert } }
      const trusting = Effect.provideService(FetchHttpClient.RequestInit, trusted)
      const good = yield* urlAt("https://good.test", "/inside")
      const other = yield* urlAt("https://other.test", "/inside")
      const bare = yield* urlAt("https://127.0.0.1", "/inside")
      const text = yield* trusting(textAt(good))
      const wrong = yield* Effect.isFailure(trusting(textAt(other)))
      const unnamed = yield* Effect.isFailure(trusting(textAt(bare)))
      const untrusted = yield* Effect.isFailure(textAt(good))

      assert.strictEqual(text, "kept inside")
      assert.deepStrictEqual([wrong, unnamed, untrusted], [true, true, true])
    }),
  )
})
