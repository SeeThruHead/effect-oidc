import type { Entry, Search } from "@effect-oidc/ldap/Directory"
import { Array, Option, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import type { DirectorySettings } from "../app/DirectorySettings.ts"
import { GroupName } from "../groups/Groups.ts"
import { Email, Profile, Username } from "../users/User.ts"
import {
  DirectoryId,
  type DirectoryGroup,
  type DirectoryPerson,
  type Snapshot,
} from "./DirectoryPlan.ts"

const decodeId = Schema.decodeOption(DirectoryId)

const decodeUsername = Schema.decodeOption(Username)

const decodeEmail = Schema.decodeOption(Email)

const decodeName = Schema.decodeOption(Profile.fields.firstName)

const decodeGroupName = Schema.decodeOption(GroupName)

type Found<A> = { readonly entry: Entry; readonly value: Option.Option<A> }

type FoundGroup = { readonly entry: Entry; readonly group: DirectoryGroup }

const bytesIn = (entry: Entry, attribute: string): Option.Option<Uint8Array> =>
  Array.head(entry.values[attribute.toLowerCase()] ?? [])

const textIn = (entry: Entry, attribute: string): string =>
  Option.match(bytesIn(entry, attribute), {
    onNone: () => "",
    onSome: (bytes) => new TextDecoder().decode(bytes).trim(),
  })

const textsIn = (entry: Entry, attribute: string): ReadonlyArray<string> =>
  (entry.values[attribute.toLowerCase()] ?? []).map((bytes) => new TextDecoder().decode(bytes))

const idIn = (entry: Entry, attribute: string): Option.Option<DirectoryId> =>
  Option.flatMap(bytesIn(entry, attribute), (bytes) => decodeId(Base64Url.encode(bytes)))

const plainDn = (dn: string): string => dn.toLowerCase().replaceAll(/\s*([,=+])\s*/g, "$1")

export const searchesFor = (settings: DirectorySettings): readonly [Search, Search] => {
  const { attributes, base, groups, people } = settings
  const { email, firstName, groupId, groupName, lastName, member, personId, username } = attributes

  return [
    { base, filter: people, attributes: [personId, username, email, firstName, lastName] },
    { base, filter: groups, attributes: [groupId, groupName, member] },
  ]
}

const groupFrom =
  ({ attributes }: DirectorySettings) =>
  (entry: Entry): Found<DirectoryGroup> => ({
    entry,
    value: Option.all({
      id: idIn(entry, attributes.groupId),
      name: decodeGroupName(textIn(entry, attributes.groupName)),
    }),
  })

const holds =
  (settings: DirectorySettings, person: Entry) =>
  ({ entry }: FoundGroup): boolean => {
    const username = textIn(person, settings.attributes.username).toLowerCase()

    return textsIn(entry, settings.attributes.member).some(
      (member) => plainDn(member) === plainDn(person.dn) || member.toLowerCase() === username,
    )
  }

const isAdminIn = (
  { adminGroup }: DirectorySettings,
  groups: ReadonlyArray<FoundGroup>,
): Option.Option<boolean> =>
  Option.map(adminGroup, (name) => groups.some(({ group }) => group.name === name))

const personFrom =
  (settings: DirectorySettings, groups: ReadonlyArray<FoundGroup>) =>
  (entry: Entry): Found<DirectoryPerson> => {
    const { attributes, emailsVerified } = settings
    const own = groups.filter(holds(settings, entry))
    const email = decodeEmail(textIn(entry, attributes.email))
    const known = Option.all({
      id: idIn(entry, attributes.personId),
      username: decodeUsername(textIn(entry, attributes.username).toLowerCase()),
      firstName: decodeName(textIn(entry, attributes.firstName)),
      lastName: decodeName(textIn(entry, attributes.lastName)),
    })

    return {
      entry,
      value: Option.map(known, ({ id, ...names }) => ({
        id,
        details: {
          ...names,
          emailVerified: emailsVerified && Option.isSome(email),
          ...Option.match(email, { onNone: () => ({}), onSome: (found) => ({ email: found }) }),
        },
        groups: own.map(({ group }) => group.id),
        isAdmin: isAdminIn(settings, own),
      })),
    }
  }

const unreadable = <A>(found: ReadonlyArray<Found<A>>): ReadonlyArray<string> =>
  found.flatMap(({ entry, value }) =>
    Option.isNone(value) ? [`${entry.dn} is left out: its id or name cannot be used here`] : [],
  )

export const snapshotFrom = (
  settings: DirectorySettings,
  people: ReadonlyArray<Entry>,
  groups: ReadonlyArray<Entry>,
): Snapshot => {
  const readGroups = groups.map(groupFrom(settings))
  const known = readGroups.flatMap(({ entry, value }) =>
    Option.toArray(Option.map(value, (group): FoundGroup => ({ entry, group }))),
  )
  const readPeople = people.map(personFrom(settings, known))

  return {
    people: Array.getSomes(readPeople.map(({ value }) => value)),
    groups: known.map(({ group }) => group),
    notes: [...unreadable(readGroups), ...unreadable(readPeople)],
  }
}
