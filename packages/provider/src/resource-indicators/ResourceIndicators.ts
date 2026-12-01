import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import type { Grant } from "../grant/Grant.ts"
import type { Scope } from "../identifier/Ids.ts"
import { InvalidTarget, orServerError } from "../endpoint/OAuthError.ts"
import { extensionEntry } from "../authorization/RequestExtensions.ts"
import { ScopeSources } from "../account/Scopes.ts"
import { words } from "../internal/SpaceDelimited.ts"
import { TokenRules, type TokenChange, type TokenRule } from "../token/TokenRules.ts"
import { Context, Array, Effect, Option, Schema } from "effect"
import { ResourceId, Resources, named, type Resource } from "./Resources.ts"

const NAME = "resource"

const decodeIds = Schema.decodeUnknownEffect(Schema.Array(ResourceId))

const decodeStored = Schema.decodeUnknownOption(Schema.Array(ResourceId))

const unknownTarget = new InvalidTarget({ description: "the resource is not known here" })

const refusedTarget = new InvalidTarget({ description: "the resource was not granted" })

const overlaps = (resource: Resource, scopes: ReadonlyArray<Scope>): boolean =>
  Array.intersection(resource.scopes, scopes).length > 0

const storedIn = ({ extensions }: Grant): ReadonlyArray<ResourceId> =>
  Option.getOrElse(decodeStored(extensions?.[NAME]), () => [])

const isCovered = (stored: ReadonlyArray<ResourceId>, { id }: Resource): boolean =>
  stored.length === 0 || stored.includes(id)

const restrictedTo = (targets: ReadonlyArray<Resource>): TokenChange => {
  const [first, ...others] = targets.map(({ id }) => id)
  if (first === undefined) return {}

  return {
    scopes: targets.flatMap(({ scopes }) => scopes),
    claims: { aud: others.length === 0 ? first : [first, ...others] },
  }
}

export class ResourceIndicators extends Context.Service<ResourceIndicators, Feature>()(
  "@effect-oidc/provider/resource-indicators/ResourceIndicators",
) {
  static readonly layer = Features.layer(
    ResourceIndicators,
    Effect.gen(function* () {
      const resources = yield* Resources

      const asked = Effect.fnUntraced(function* (parameter: string | undefined) {
        const ids = yield* Effect.mapError(decodeIds(words(parameter ?? "")), () => unknownTarget)
        const all = yield* resources.all

        return yield* Effect.forEach(Array.dedupe(ids), (id) =>
          Effect.mapError(Effect.fromOption(named(all, id)), () => unknownTarget),
        )
      })

      const rule: TokenRule = Effect.fn("ResourceIndicators.rule")(function* (request) {
        const stored = storedIn(request.grant)
        const wanted = yield* asked(request.presented.parameters[NAME])
        const isGranted = (resource: Resource): boolean =>
          isCovered(stored, resource) && overlaps(resource, request.scopes)
        if (!wanted.every(isGranted)) return yield* refusedTarget
        if (wanted.length > 0) return restrictedTo(wanted)

        const all = yield* resources.all
        const kept = all
          .filter(({ id }) => stored.includes(id))
          .filter((resource) => overlaps(resource, request.scopes))
        if (stored.length > 0 && kept.length === 0) return yield* refusedTarget

        return restrictedTo(kept)
      }, orServerError)

      return [
        ScopeSources.entry(
          NAME,
          resources.all.pipe(
            Effect.map((all) =>
              Object.fromEntries(all.flatMap((each) => each.scopes.map((scope) => [scope, []]))),
            ),
            Effect.catch((error) => Effect.as(Effect.logError(error), {})),
          ),
        ),
        extensionEntry({
          name: NAME,
          asksEveryTime: false,
          describe: () => [],
          read: Effect.fn("ResourceIndicators.read")(function* (request) {
            const wanted = yield* asked(request.parameters[NAME])
            if (!wanted.every((resource) => overlaps(resource, request.scopes)))
              return yield* refusedTarget

            return wanted.length === 0 ? Option.none() : Option.some(wanted.map(({ id }) => id))
          }, orServerError),
        }),
        TokenRules.entry(NAME, rule),
      ]
    }),
  )
}
