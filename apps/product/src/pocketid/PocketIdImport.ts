import { AccountId, ClientId } from "@effect-oidc/provider/identifier/Ids"
import * as Cbor from "@effect-oidc/webauthn/Cbor"
import * as CoseKey from "@effect-oidc/webauthn/CoseKey"
import { CredentialId } from "@effect-oidc/webauthn/Ids"
import { Passkeys } from "@effect-oidc/passkeys/Passkeys"
import { Array, DateTime, Effect, HashMap, Option, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { ApiKeys } from "../account/ApiKeys.ts"
import { Settings } from "../app/Settings.ts"
import { AuditLog } from "../audit/AuditLog.ts"
import { Clients } from "../clients/Clients.ts"
import { GroupName, Groups, type Group } from "../groups/Groups.ts"
import type { GroupId, Profile, User, Username } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import {
  PocketIdDatabase,
  type PocketClient,
  type PocketGroup,
  type PocketPasskey,
  type PocketUser,
} from "./PocketIdDatabase.ts"
import * as Mapping from "./PocketIdMapping.ts"

type Step = { readonly moved: number; readonly notes: ReadonlyArray<string> }

type GroupStep = Step & { readonly pair: Option.Option<readonly [string, GroupId]> }

export type Imported = {
  readonly users: number
  readonly groups: number
  readonly passkeys: number
  readonly clients: number
  readonly notes: ReadonlyArray<string>
}

const decodeAccount = Schema.decodeEffect(AccountId)

const decodeClientId = Schema.decodeEffect(ClientId)

const decodeGroupName = Schema.decodeOption(GroupName)

const moved = (notes: ReadonlyArray<string> = []): Step => ({ moved: 1, notes })

const left = (note: string): Step => ({ moved: 0, notes: [note] })

const totalOf = (steps: ReadonlyArray<Step>): Step => ({
  moved: steps.reduce((total, step) => total + step.moved, 0),
  notes: steps.flatMap(({ notes }) => notes),
})

const groupStep = (from: PocketGroup, to: Group, step: Step): GroupStep => ({
  ...step,
  pair: Option.some([from.id, to.id]),
})

const refusedGroup = ({ name }: PocketGroup): GroupStep => ({
  ...left(`group ${name} was not moved: its name cannot be used here`),
  pair: Option.none(),
})

const isWorkingAdmin = ({ admin, disabled }: Profile): boolean => admin && !disabled

const namedClient = ({ id, name }: PocketClient): string => `app ${name ?? id}`

export const importPocketId = Effect.fn("PocketId.import")(function* () {
  const { adminName } = yield* Settings
  const database = yield* PocketIdDatabase
  const apiKeys = yield* ApiKeys
  const audit = yield* AuditLog
  const clients = yield* Clients
  const groups = yield* Groups
  const passkeys = yield* Passkeys
  const users = yield* Users
  const contents = yield* database.contents
  const now = yield* DateTime.now

  const moveGroup = Effect.fnUntraced(function* (from: PocketGroup) {
    const name = decodeGroupName(from.name)
    if (Option.isNone(name)) return refusedGroup(from)

    const present = yield* groups.list
    const same = present.find((group) => group.name === name.value)
    if (same !== undefined)
      return groupStep(from, same, left(`group ${from.name} was already here`))

    const made = yield* groups.create(name.value, Mapping.claimsOfGroup(contents, from))

    return groupStep(from, made, moved())
  })

  const isUntouched = Effect.fnUntraced(function* (holder: User) {
    const entries = yield* audit.ofAccount(holder.id)
    const own = yield* passkeys.ofAccount(holder.id)

    return entries.length === 0 && own.length === 0
  })

  const makeRoomFor = Effect.fnUntraced(function* (username: Username) {
    if (username !== adminName) return
    const holder = yield* users.named(username)
    if (Option.isNone(holder)) return
    if (!(yield* isUntouched(holder.value))) return

    yield* apiKeys.removeAll(holder.value.id)
    yield* users.remove(holder.value.id)
  })

  const moveUser = Effect.fnUntraced(
    function* (user: PocketUser, known: Mapping.KnownGroups) {
      const id = yield* decodeAccount(user.id)
      const present = yield* users.find(id)
      if (Option.isSome(present)) return left(`person ${user.username} was already here`)

      const profile = yield* Mapping.profileFor(contents, user, known)
      if (isWorkingAdmin(profile)) yield* makeRoomFor(profile.username)
      yield* users.create(profile, id)

      return moved(
        user.username === profile.username
          ? []
          : [`person ${user.username} is now ${profile.username}`],
      )
    },
    (effect, { username }) =>
      effect.pipe(
        Effect.catchTags({
          NameTaken: ({ message }) =>
            Effect.succeed(left(`person ${username} was not moved: ${message}`)),
          SchemaError: () =>
            Effect.succeed(
              left(`person ${username} was not moved: their details cannot be used here`),
            ),
        }),
      ),
  )

  const movePasskey = Effect.fnUntraced(
    function* (passkey: PocketPasskey) {
      const account = yield* decodeAccount(passkey.user_id ?? "")
      const owner = yield* users.find(account)
      if (Option.isNone(owner)) return left(`passkey ${passkey.name} has no owner here`)

      const key = yield* Effect.flatMap(Cbor.decode(passkey.public_key), CoseKey.decode)
      const isNew = yield* passkeys.restore({
        id: CredentialId.make(Base64Url.encode(passkey.credential_id)),
        account,
        name: passkey.name === "" ? "Passkey" : passkey.name,
        key,
        signCount: 0,
        backedUp: passkey.backup_state,
        createdAt: DateTime.makeUnsafe(passkey.created_at * 1000),
      })

      return isNew ? moved() : left(`passkey ${passkey.name} was already here`)
    },
    (effect, passkey) =>
      Effect.catchTag(effect, ["CborInvalid", "CoseKeyInvalid", "SchemaError"], () =>
        Effect.succeed(left(`passkey ${passkey.name} was not moved: its key is not supported`)),
      ),
  )

  const moveClient = Effect.fnUntraced(
    function* (client: PocketClient, known: Mapping.KnownGroups) {
      const name = namedClient(client)
      const retirement = Mapping.retirementOf(client)
      if (retirement !== undefined) return left(`${name} was not moved: ${retirement}`)

      const id = yield* decodeClientId(client.id)
      const settings = yield* Mapping.settingsFor(contents, client, known)
      const secrets = client.is_public ? [] : Mapping.secretsOf(client, now)
      yield* clients.create(settings, { id, secrets })
      const refused = Mapping.refusedUris(client)

      return moved([
        ...refused.map((uri) => `${name} lost the address ${uri}: it must be exact and secure`),
        ...Mapping.lossesOf(client, secrets).map((loss) => `${name} ${loss}`),
      ])
    },
    (effect, client) =>
      effect.pipe(
        Effect.catchTags({
          ClientRefused: ({ reason }) =>
            Effect.succeed(left(`${namedClient(client)} was not moved: ${reason}`)),
          SchemaError: () =>
            Effect.succeed(
              left(`${namedClient(client)} was not moved: its settings cannot be used here`),
            ),
        }),
      ),
  )

  const groupSteps = yield* Effect.forEach(contents.groups, moveGroup)
  const known = HashMap.fromIterable(Array.getSomes(groupSteps.map(({ pair }) => pair)))
  const userSteps = yield* Effect.forEach(contents.users, (user) => moveUser(user, known))
  const passkeySteps = yield* Effect.forEach(contents.passkeys, movePasskey)
  const clientSteps = yield* Effect.forEach(contents.clients, (client) => moveClient(client, known))
  const every = totalOf([...groupSteps, ...userSteps, ...passkeySteps, ...clientSteps])
  const imported: Imported = {
    groups: totalOf(groupSteps).moved,
    users: totalOf(userSteps).moved,
    passkeys: totalOf(passkeySteps).moved,
    clients: totalOf(clientSteps).moved,
    notes: every.notes,
  }

  return imported
})
