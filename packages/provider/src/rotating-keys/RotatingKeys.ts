import { KeyStore, NoSigningKey } from "../keys/KeyStore.ts"
import * as Table from "../storage/Table.ts"
import {
  Array,
  Cache,
  Context,
  DateTime,
  Duration,
  Effect,
  Layer,
  Option,
  Redacted,
  Schedule,
  Schema,
} from "effect"
import { Aead, Digest, SecureRandom, Signature } from "effect/crypto"
import { Jwe, Jwk, Jwks } from "effect/jose"
import { StoredKey, isDue, publishedKeys, signingKey, type Periods } from "./KeySchedule.ts"

const TAG = "signing"

const KNOWN_FOR = Duration.seconds(5)

const CHECK_EVERY = Duration.minutes(10)

const CAPACITY = 100

const PrivateText = Schema.fromJsonString(Jwk.PrivateJwk)

const decodePrivate = Schema.decodeEffect(PrivateText)

const encodePrivate = Schema.encodeEffect(PrivateText)

export class KeysUnavailable extends Schema.TaggedError<
  KeysUnavailable,
  { readonly brand: unique symbol }
>()("KeysUnavailable", { cause: Schema.Defect() }) {}

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new KeysUnavailable({ cause }))

export type Options = Periods & {
  readonly algorithms: ReadonlyArray<Jwk.AsymmetricAlgorithm>
  readonly wrappingKey: Redacted.Redacted<Jwk.SecretJwk>
}

export class RotatingKeys extends Context.Service<
  RotatingKeys,
  {
    readonly all: Effect.Effect<ReadonlyArray<StoredKey>, KeysUnavailable>
    readonly rotate: (algorithm: Jwk.AsymmetricAlgorithm) => Effect.Effect<void, KeysUnavailable>
    readonly rotateDue: Effect.Effect<void, KeysUnavailable>
  }
>()("@effect-oidc/provider/rotating-keys/RotatingKeys") {
  static readonly layer = (options: Options) =>
    Layer.effectContext(
      Effect.gen(function* () {
        const table = yield* Table.make("signing-keys", StoredKey)
        const wrappingKey = yield* Jwk.importSecret(options.wrappingKey, "dir")
        const crypto = yield* Effect.context<
          Aead.Aead | Digest.Digest | SecureRandom.SecureRandom | Signature.Signature
        >()
        const [known, forget] = yield* Effect.cachedInvalidateWithTTL(
          unavailable(table.tagged(TAG)),
          KNOWN_FOR,
        )

        const unwrap = Effect.fnUntraced(function* (key: StoredKey) {
          const { plaintext } = yield* Jwe.decrypt(key.wrapped, wrappingKey)
          const jwk = yield* decodePrivate(new TextDecoder().decode(plaintext))

          return yield* Jwk.importPrivate(Redacted.make(jwk), key.algorithm)
        }, Effect.provideContext(crypto))

        const imported = yield* Cache.make({
          capacity: CAPACITY,
          timeToLive: Duration.infinity,
          lookup: (key: StoredKey) => unwrap(key),
        })

        const create = Effect.fnUntraced(
          function* (algorithm: Jwk.AsymmetricAlgorithm, activeFrom: DateTime.Utc) {
            const pair = yield* Jwk.generateKeyPair({ algorithm })
            const kid = yield* Jwk.thumbprint(pair.publicKey)
            const jwk = { ...Redacted.value(pair.privateKey), kid }
            const text = yield* encodePrivate(jwk)
            const wrapped = yield* Jwe.encrypt(new TextEncoder().encode(text), wrappingKey)

            yield* table.insert(
              kid,
              {
                kid,
                algorithm,
                published: { ...pair.publicKey, kid },
                wrapped: Redacted.value(wrapped),
                activeFrom,
              },
              { tags: [TAG] },
            )
          },
          Effect.provideContext(crypto),
          unavailable,
        )

        const dropOld = Effect.fnUntraced(function* (now: DateTime.Utc) {
          const all = yield* table.tagged(TAG)
          const kept = publishedKeys(all, now, options).map((key) => key.kid)
          const old = all.filter((key) => !kept.includes(key.kid))

          yield* Effect.forEach(old, (key) => table.remove(key.kid), { discard: true })
        }, unavailable)

        const rotate = Effect.fn("RotatingKeys.rotate")(function* (
          algorithm: Jwk.AsymmetricAlgorithm,
        ) {
          const now = yield* DateTime.now
          const all = yield* known
          const isFirst = Option.isNone(signingKey(all, algorithm, now))

          yield* create(algorithm, isFirst ? now : DateTime.addDuration(now, options.announceFor))
          yield* dropOld(now)
          yield* forget
        })

        const rotateDue = Effect.gen(function* () {
          const now = yield* DateTime.now
          const all = yield* known
          const due = options.algorithms.filter((algorithm) => isDue(all, algorithm, now, options))

          yield* Effect.forEach(due, rotate, { discard: true })
        }).pipe(Effect.withSpan("RotatingKeys.rotateDue"))

        const current = Effect.gen(function* () {
          const now = yield* DateTime.now
          const all = yield* Effect.orDie(known)

          return { now, keys: publishedKeys(all, now, options) }
        })

        const signing = Effect.fn("RotatingKeys.signing")(function* (algorithm: string) {
          const { keys, now } = yield* current
          const key = signingKey(keys, algorithm, now)
          if (Option.isNone(key)) return yield* new NoSigningKey({ algorithm })

          return yield* Effect.orDie(Cache.get(imported, key.value))
        })

        const published = Effect.map(current, ({ keys }) => keys.map((key) => key.published))

        const resolve: Jwks.Jwks["Service"]["resolve"] = Effect.fnUntraced(function* (selection) {
          const keys = yield* published
          const jwks = yield* Jwks.makeLocal({ keys })

          return yield* jwks.resolve(selection)
        })

        yield* rotateDue
        yield* rotateDue.pipe(
          Effect.catch((error) => Effect.logError(error)),
          Effect.schedule(Schedule.spaced(CHECK_EVERY)),
          Effect.forkScoped,
        )

        return Context.make(RotatingKeys, RotatingKeys.of({ all: known, rotate, rotateDue })).pipe(
          Context.add(
            KeyStore,
            KeyStore.of({
              algorithms: Effect.succeed(Array.dedupe(options.algorithms)),
              signing,
              published,
              resolve,
            }),
          ),
        )
      }),
    )
}
