import { Effect, FileSystem, Redacted, Schema } from "effect"
import { Jwk } from "effect/jose"

export const names = ["first", "second"] as const

const PrivateKey = Schema.StructWithRest(Schema.Struct({ kty: Schema.String, d: Schema.String }), [
  Schema.Record(Schema.String, Schema.Json),
])

const FapiKeys = Schema.Struct({ first: PrivateKey, second: PrivateKey })
export type FapiKeys = typeof FapiKeys.Type

const File = Schema.fromJsonString(FapiKeys)

const decodeFile = Schema.decodeEffect(File)

const encodeFile = Schema.encodeEffect(File)

const decodeKey = Schema.decodeUnknownEffect(PrivateKey)

const makeKey = Effect.fnUntraced(function* (kid: string) {
  const { privateKey } = yield* Jwk.generateKeyPair({ algorithm: "PS256", kid })
  const jwk = yield* decodeKey(Redacted.value(privateKey))

  return { ...jwk, kid, alg: "PS256", use: "sig" }
})

export const write = Effect.fn("FapiKeys.write")(function* (path: string) {
  const files = yield* FileSystem.FileSystem
  const text = yield* encodeFile({
    first: yield* makeKey("first"),
    second: yield* makeKey("second"),
  })

  yield* files.writeFileString(path, text)
})

export const read = Effect.fn("FapiKeys.read")(function* (path: string) {
  const files = yield* FileSystem.FileSystem
  const text = yield* files.readFileString(path)

  return yield* decodeFile(text)
})

const secretNames = new Set(["d", "p", "q", "dp", "dq", "qi"])

export const published = (key: FapiKeys["first"]): Schema.JsonObject =>
  Object.fromEntries(Object.entries(key).filter(([name]) => !secretNames.has(name)))
