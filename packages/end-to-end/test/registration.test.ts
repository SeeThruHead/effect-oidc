import { Subjects } from "@effect-oidc/provider/account/Subjects"
import { assert, describe, layer } from "@effect/vitest"
import { Effect } from "effect"
import { Access } from "@effect-oidc/provider/client-registration/RegistrationEndpoint"
import { layer as siteLayer, visitor, type Visitor } from "../support/Browser.ts"
import {
  authorizeUrl,
  basic,
  bearer,
  claimsOf,
  codeIn,
  exchange,
  interactionOf,
  signIn,
  tokensIn,
} from "../support/Flow.ts"
import { account, callback, issuer, secret, webClient } from "../support/Provider.ts"
import { publish } from "@effect-oidc/provider/testing/Receiver"
import { attempt, register, registrationIn, sendJson } from "../support/Registered.ts"

const tokensOf = Effect.fnUntraced(function* (ada: Visitor, client: string) {
  const reply = yield* signIn(ada, { client_id: client })
  const answered = yield* exchange(ada, codeIn(reply), {}, basic(client, secret))

  return yield* tokensIn(answered.json)
})

layer(siteLayer({ access: Access.Open() }))("open registration", (it) => {
  it.effect("needs no access token", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.send("/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ redirect_uris: [callback] }),
      })

      assert.strictEqual(reply.status, 201)
    }),
  )
})

layer(siteLayer())("dynamic registration", (it) => {
  describe("registering", () => {
    it.effect("gives a client that can sign someone in", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id, client_secret = "" } = yield* register(ada, {
          client_name: "Sprocket",
          logo_uri: "https://app.example/logo.png",
          logo_dark_uri: "https://app.example/dark.png",
          policy_uri: "https://app.example/policy",
          tos_uri: "https://app.example/tos",
        })
        const asked = yield* ada.get(authorizeUrl({ client_id }))
        const page = yield* ada.get(interactionOf(asked))
        const consent = yield* ada.post(`${interactionOf(asked)}/sign-in`, {
          username: "ada",
          password: "right",
        })
        const reply = yield* ada.post(`${interactionOf(consent)}/consent`, { scope: "openid" })
        const answered = yield* exchange(ada, codeIn(reply), {}, basic(client_id, client_secret))

        assert.include(page.body, "Sprocket")
        assert.include(
          page.body,
          `srcset="https://app.example/dark.png"><img class="logo" src="https://app.example/logo.png"`,
        )
        assert.include(page.body, `href="https://app.example/policy"`)
        assert.include(page.body, `href="https://app.example/tos"`)
        assert.strictEqual(answered.status, 200)
      }),
    )

    it.effect("shows one logo on every page when there is no dark one", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id } = yield* register(ada, { logo_uri: "https://app.example/logo.png" })
        const asked = yield* ada.get(authorizeUrl({ client_id }))
        const page = yield* ada.get(interactionOf(asked))

        assert.include(page.body, `<img class="logo" src="https://app.example/logo.png"`)
        assert.notInclude(page.body, "<picture>")
      }),
    )

    it.effect("fills in what was left out, and returns what was given", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* attempt(ada, { contacts: ["a@b.example"], custom: 1 })

        assert.strictEqual(reply.status, 201)
        assert.deepInclude(reply.json, { contacts: ["a@b.example"], custom: 1 })
        assert.include(reply.json, { client_secret_expires_at: 0 })
      }),
    )

    it.effect("names a client without a name after its address", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id } = yield* register(ada, { scope: "openid email" })
        const asked = yield* ada.get(authorizeUrl({ client_id }))
        const page = yield* ada.get(interactionOf(asked))

        assert.include(page.body, "app.example")
        assert.notInclude(page.body, "<img")
        assert.notInclude(page.body, `class="terms"`)
      }),
    )

    it.effect("gives a public client no secret and no way around PKCE", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { client_id, client_secret } = yield* register(ada, {
          token_endpoint_auth_method: "none",
          application_type: "native",
          redirect_uris: ["com.example.app:/cb"],
        })
        const reply = yield* ada.get(
          authorizeUrl({ client_id, redirect_uri: "com.example.app:/cb" }),
        )

        assert.isUndefined(client_secret)
        assert.strictEqual(reply.location.searchParams.get("error"), "invalid_request")
      }),
    )

    it.effect.each([
      [
        "a redirect URI with a fragment",
        { redirect_uris: [`${callback}#x`] },
        "invalid_redirect_uri",
      ],
      ["no redirect URI", { redirect_uris: [] }, "invalid_redirect_uri"],
      ["an unknown method", { token_endpoint_auth_method: "magic" }, "invalid_client_metadata"],
      ["an unknown grant", { grant_types: ["magic"] }, "invalid_client_metadata"],
      ["an unknown response", { response_types: ["magic"] }, "invalid_client_metadata"],
      ["an unknown algorithm", { id_token_signed_response_alg: "none" }, "invalid_client_metadata"],
      ["a logo that is not a web page", { logo_uri: "data:x" }, "invalid_client_metadata"],
      [
        "keys in two places",
        { jwks: { keys: [] }, jwks_uri: "https://app.example/jwks" },
        "invalid_client_metadata",
      ],
      [
        "private_key_jwt without keys",
        { token_endpoint_auth_method: "private_key_jwt" },
        "invalid_client_metadata",
      ],
      ["keys inside the network", { jwks_uri: "https://10.0.0.1/jwks" }, "invalid_client_metadata"],
      [
        "a back channel inside the network",
        { backchannel_logout_uri: "https://nas.local/out" },
        "invalid_client_metadata",
      ],
      ["a request URI that is not one", { request_uris: [7] }, "invalid_client_metadata"],
      ["an unknown subject type", { subject_type: "magic" }, "invalid_client_metadata"],
    ] as const)(
      "with %s is refused",
      Effect.fn(function* ([, metadata, error]) {
        const ada = yield* visitor
        const reply = yield* attempt(ada, { ...metadata })

        assert.strictEqual(reply.status, 400)
        assert.include(reply.json, { error })
      }),
    )

    it.effect("needs the access token, and JSON", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const none = yield* ada.post("/register", {})
        const wrong = yield* sendJson(ada, "POST", "/register", {}, "wrong")
        const bare = yield* sendJson(ada, "POST", "/register", {}, "let-me-register")
        const list = yield* sendJson(ada, "POST", "/register", [], "let-me-register")
        const form = yield* ada.post("/register", {}, bearer("let-me-register"))

        assert.include(none.json, { error: "invalid_token" })
        assert.include(wrong.json, { error: "invalid_token" })
        assert.include(bare.json, { error: "invalid_redirect_uri" })
        assert.include(list.json, { error: "invalid_client_metadata" })
        assert.include(form.json, { error: "invalid_request" })
      }),
    )
  })

  describe("managing a registration", () => {
    it.effect("reads, replaces with a new token and secret, and deletes", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const first = yield* register(ada, { client_name: "One" })
        const url = new URL(first.registration_client_uri)
        const path = `${url.pathname}${url.search}`
        const read = yield* ada.get(path, bearer(first.registration_access_token))
        const replaced = yield* sendJson(
          ada,
          "PUT",
          path,
          { redirect_uris: [callback], client_name: "Two" },
          first.registration_access_token,
        )
        const stale = yield* ada.get(path, bearer(first.registration_access_token))
        const { registration_access_token } = yield* registrationIn(replaced.json)
        const removed = yield* ada.send(path, {
          method: "DELETE",
          headers: bearer(registration_access_token),
        })
        const gone = yield* ada.get(authorizeUrl({ client_id: first.client_id }))

        assert.strictEqual(url.origin, issuer)
        assert.include(read.json, { client_name: "One" })
        assert.notProperty(read.json, "client_secret")
        assert.include(replaced.json, { client_name: "Two", client_id: first.client_id })
        assert.strictEqual(stale.status, 401)
        assert.strictEqual(removed.status, 204)
        assert.strictEqual(gone.status, 400)
      }),
    )

    it.effect("is refused without the registration's own token", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const one = yield* register(ada)
        const two = yield* register(ada)
        const path = `/register/client?client_id=${one.client_id}`
        const replies = yield* Effect.all([
          ada.get(path),
          ada.get(path, bearer(two.registration_access_token)),
          ada.get("/register/client", bearer(one.registration_access_token)),
          ada.get("/register/client?client_id=nobody", bearer(one.registration_access_token)),
        ])

        replies.map((reply) => assert.strictEqual(reply.status, 401))
      }),
    )
  })

  describe("pairwise subjects", () => {
    const subjectFor = Effect.fnUntraced(function* (redirectUri: string) {
      const ada = yield* visitor
      const { client_id, client_secret = "" } = yield* register(ada, {
        redirect_uris: [redirectUri],
        subject_type: "pairwise",
      })
      const changes = { client_id, redirect_uri: redirectUri }
      const consent = yield* signIn(ada, changes)
      const reply = yield* ada.post(`${interactionOf(consent)}/consent`, { scope: "openid" })
      const answered = yield* exchange(
        ada,
        codeIn(reply),
        { redirect_uri: redirectUri },
        basic(client_id, client_secret),
      )
      const { access_token, id_token } = yield* tokensIn(answered.json)
      const claims = yield* claimsOf(id_token)
      const info = yield* ada.get("/userinfo", bearer(access_token))

      return { idToken: claims["sub"], info: info.json }
    })

    it.effect("are the same for apps on one host and different on another", () =>
      Effect.gen(function* () {
        const one = yield* subjectFor("https://one.example/a")
        const same = yield* subjectFor("https://one.example/b")
        const other = yield* subjectFor("https://two.example/a")

        assert.notStrictEqual(one.idToken, "ada")
        assert.deepInclude(one.info, { sub: one.idToken })
        assert.strictEqual(one.idToken, same.idToken)
        assert.notStrictEqual(one.idToken, other.idToken)
      }),
    )

    it.effect("across hosts need a sector that lists every redirect URI", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const uris = ["https://one.example/a", "https://two.example/a"]
        const sector = "https://sector.example/uris.json"
        const wanted = { redirect_uris: uris, subject_type: "pairwise" }
        const without = yield* attempt(ada, wanted)
        yield* publish(sector, JSON.stringify(uris))
        const listed = yield* attempt(ada, { ...wanted, sector_identifier_uri: sector })
        yield* publish(sector, JSON.stringify(uris.slice(1)))
        const unlisted = yield* attempt(ada, { ...wanted, sector_identifier_uri: sector })
        yield* publish(sector, "not json")
        const unreadable = yield* attempt(ada, { ...wanted, sector_identifier_uri: sector })

        assert.include(without.json, { error: "invalid_client_metadata" })
        assert.strictEqual(listed.status, 201)
        assert.include(unlisted.json, { error: "invalid_client_metadata" })
        assert.include(unreadable.json, { error: "invalid_client_metadata" })
      }),
    )
  })

  it.effect("a client whose branding and settings cannot be read is shown plainly", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const asked = yield* ada.get(authorizeUrl({ client_id: "muddled" }))
      const page = yield* ada.get(interactionOf(asked))
      const { id_token } = yield* tokensOf(ada, "muddled")
      const claims = yield* claimsOf(id_token)

      assert.notInclude(page.body, "<img")
      assert.strictEqual(claims["sub"], "ada")
    }),
  )

  it.effect("a pairwise client without redirect URIs is its own sector", () =>
    Effect.gen(function* () {
      const subjects = yield* Subjects
      const client = yield* webClient("headless", secret, {
        redirectUris: [],
        metadata: { subject_type: "pairwise" },
      })
      const subject = yield* subjects.of(client, account.id)

      assert.notStrictEqual(subject, "ada")
    }),
  )

  it.effect("a client can have its userinfo signed", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { client_id, client_secret = "" } = yield* register(ada, {
        userinfo_signed_response_alg: "RS256",
      })
      const consent = yield* signIn(ada, { client_id })
      const reply = yield* ada.post(`${interactionOf(consent)}/consent`, { scope: "openid" })
      const answered = yield* exchange(ada, codeIn(reply), {}, basic(client_id, client_secret))
      const { access_token } = yield* tokensIn(answered.json)
      const info = yield* ada.get("/userinfo", bearer(access_token))
      const claims = yield* claimsOf(info.body)

      assert.strictEqual(info.headers.get("content-type"), "application/jwt")
      assert.deepStrictEqual(claims, { sub: "ada", iss: issuer, aud: client_id })
    }),
  )
})
