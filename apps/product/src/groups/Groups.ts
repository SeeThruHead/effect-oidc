import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import { Array, Context, Effect, Layer, Schema } from "effect"
import { GroupId } from "../users/User.ts"

const ALL = "all"

export const GroupName = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,62}[A-Za-z0-9])?$/),
).pipe(Schema.brand("GroupName"))
export type GroupName = typeof GroupName.Type

export const Group = Schema.Struct({
  id: GroupId,
  name: GroupName,
  claims: Schema.JsonObject,
})
export type Group = typeof Group.Type

export class GroupsUnavailable extends Schema.TaggedError<
  GroupsUnavailable,
  { readonly brand: unique symbol }
>()("GroupsUnavailable", { cause: Schema.Defect() }) {}

export class GroupNameTaken extends Schema.TaggedError<
  GroupNameTaken,
  { readonly brand: unique symbol }
>()("GroupNameTaken", {}) {}

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new GroupsUnavailable({ cause }))

export class Groups extends Context.Service<
  Groups,
  {
    readonly create: (
      name: GroupName,
      claims: Schema.JsonObject,
    ) => Effect.Effect<Group, GroupNameTaken | GroupsUnavailable>
    readonly update: (group: Group) => Effect.Effect<void, GroupNameTaken | GroupsUnavailable>
    readonly remove: (id: GroupId) => Effect.Effect<void, GroupsUnavailable>
    readonly list: Effect.Effect<ReadonlyArray<Group>, GroupsUnavailable>
    readonly among: (
      ids: ReadonlyArray<GroupId>,
    ) => Effect.Effect<ReadonlyArray<Group>, GroupsUnavailable>
  }
>()("@effect-oidc/product/Groups") {
  static readonly layer = Layer.effect(
    Groups,
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const table = yield* Table.make("groups", Group)
      const list = unavailable(table.tagged(ALL))

      const checkName = Effect.fnUntraced(function* (name: GroupName, owner?: GroupId) {
        const groups = yield* list
        const taken = groups.some((group) => group.name === name && group.id !== owner)
        if (taken) return yield* new GroupNameTaken()
      })

      const create = Effect.fn("Groups.create")(function* (
        name: GroupName,
        claims: Schema.JsonObject,
      ) {
        yield* checkName(name)
        const id = yield* secrets.mintId((text) => GroupId.make(text))
        const group: Group = { id, name, claims }
        yield* unavailable(table.insert(id, group, { tags: [ALL] }))

        return group
      })

      const update = Effect.fn("Groups.update")(function* (group: Group) {
        yield* checkName(group.name, group.id)
        yield* unavailable(table.change(group.id, () => ({ value: group, result: undefined })))
      })

      const among = Effect.fn("Groups.among")(function* (ids: ReadonlyArray<GroupId>) {
        const found = yield* Effect.forEach(ids, (id) => table.find(id))

        return Array.getSomes(found)
      }, unavailable)

      return Groups.of({
        create,
        update,
        remove: (id) => Effect.asVoid(unavailable(table.remove(id))),
        list,
        among,
      })
    }),
  )
}
