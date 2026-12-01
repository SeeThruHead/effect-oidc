import { assert, layer } from "@effect/vitest"
import { Effect } from "effect"
import { layer as siteLayer, visitor, type Reply } from "../support/Browser.ts"
import { authorizeUrl, codeIn, interactionOf, signIn, tokens } from "../support/Flow.ts"
import { issuer, signedOut } from "../support/Provider.ts"

const EVIL = "evil.example"

const forged = {
  host: EVIL,
  "x-forwarded-host": EVIL,
  "x-forwarded-proto": "http",
  "x-forwarded-port": "1",
  forwarded: `host=${EVIL};proto=http`,
  "x-original-host": EVIL,
  origin: `https://${EVIL}`,
  referer: `https://${EVIL}/`,
}

const written = (reply: Reply): string => [reply.body, ...reply.headers.values()].join("\n")

const policyOf = ({ headers }: Reply): string =>
  /form-action ([^;]*)/.exec(headers.get("content-security-policy") ?? "")?.[1] ?? ""

layer(siteLayer())("an address", (it) => {
  it.effect.each([
    "/.well-known/openid-configuration",
    "/jwks",
    authorizeUrl(),
    authorizeUrl({ client_id: "nobody" }),
    authorizeUrl({ prompt: "none" }),
    "/end-session",
  ])(
    "that is asked of a host that is not ours is of our issuer still: %s",
    Effect.fnUntraced(function* (path) {
      const ada = yield* visitor
      const reply = yield* ada.send(path, { method: "GET", headers: forged })

      assert.notInclude(written(reply), EVIL)
      assert.notInclude(written(reply), "http://op")
    }),
  )

  it.effect("in the discovery document is under the issuer", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.send("/.well-known/openid-configuration", {
        method: "GET",
        headers: forged,
      })
      const addresses = [...reply.body.matchAll(/"(https?:[^"]*)"/g)].map(([, found]) => found)

      assert.isNotEmpty(addresses)
      assert.isTrue(addresses.every((found) => found?.startsWith(issuer)))
    }),
  )
})

layer(siteLayer())("a page with a form", (it) => {
  it.effect("may send it here, and on to the app where it ends there", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const asked = yield* ada.get(authorizeUrl())
      const page = yield* ada.get(interactionOf(asked))
      const refused = yield* ada.post(`${interactionOf(asked)}/sign-in`, {
        username: "ada",
        password: "wrong",
      })
      const problem = yield* ada.get(authorizeUrl({ client_id: "nobody" }))

      assert.deepStrictEqual(
        [policyOf(page), policyOf(refused), policyOf(problem)],
        ["'self' https:", "'self' https:", "'self'"],
      )
    }),
  )

  it.effect("of a sign-out may send it on to where the app asked for", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* signIn(ada)
      const onward = new URLSearchParams({
        client_id: "web",
        post_logout_redirect_uri: signedOut,
      }).toString()
      const asked = yield* ada.get(`/end-session?${onward}`)
      const page = yield* ada.get(asked.location.pathname)
      const plain = yield* ada.get("/end-session")
      const plainPage = yield* ada.get(plain.location.pathname)

      assert.deepStrictEqual([policyOf(page), policyOf(plainPage)], ["'self' https:", "'self'"])
    }),
  )

  it.effect("of a sign-out is no use to another site", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { id_token = "" } = yield* tokens(ada)
      const asked = yield* ada.get("/end-session")
      const elsewhere = yield* visitor
      const shown = yield* elsewhere.get(asked.location.pathname)
      const posted = yield* elsewhere.post(asked.location.pathname, {})
      const still = yield* ada.get(authorizeUrl({ prompt: "none", id_token_hint: id_token }))

      assert.deepStrictEqual([shown.status, posted.status], [410, 410])
      assert.notStrictEqual(codeIn(still), "")
    }),
  )
})
