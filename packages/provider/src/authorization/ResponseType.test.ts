import { assert, describe, it, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { Features } from "../feature/Features.ts"
import { Grants } from "../grant/Grants.ts"
import { AuthorizationCode, ClientId } from "../identifier/Ids.ts"
import * as Installed from "../testing/Installed.ts"
import { callback, clientWith, grantWith } from "../testing/Samples.ts"
import { CodeResponse, ResponseTypes, normalized } from "./ResponseType.ts"

describe("the name of a response type", () => {
  it.each([
    ["code", "code"],
    [" token  id_token code ", "code id_token token"],
    ["code code", "code"],
    ["", ""],
  ])("%o is %o", (given, expected) => {
    assert.strictEqual(normalized(given), expected)
  })
})

const code = AuthorizationCode.make("c".repeat(43))

const Issuing = Layer.mock(Grants, { issueCode: () => Effect.succeed(code) })

layer(CodeResponse.layer.pipe(Layer.provide(Issuing), Layer.provideMerge(Features.layer)))(
  "the code response",
  (test) => {
    test.effect("is a code of the grant, in the query, and no token", () =>
      Effect.gen(function* () {
        const { respond, ...type } = yield* Installed.entry(ResponseTypes, "code")
        const web = ClientId.make("web")
        const fields = yield* respond({
          client: clientWith(),
          grant: grantWith(),
          request: {
            client: web,
            responseType: "code",
            target: { client: web, redirectUri: callback, mode: "query" },
            scopes: [],
            prompts: [],
          },
        })

        assert.deepStrictEqual(fields, { code })
        assert.deepStrictEqual(type, {
          defaultMode: "query",
          carriesTokens: false,
          needsNonce: false,
          issuesCode: true,
        })
      }),
    )
  },
)
