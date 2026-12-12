import * as Table from "@effect-oidc/provider/storage/Table"
import { Directory } from "@effect-oidc/ldap/Directory"
import { Context, Effect, Layer, Option, Schedule, Schema, Semaphore } from "effect"
import { SignOut } from "../access/SignOut.ts"
import type { DirectorySettings } from "../app/DirectorySettings.ts"
import { AuditEvent, AuditLog, fromInside } from "../audit/AuditLog.ts"
import { Groups } from "../groups/Groups.ts"
import { Users } from "../users/Users.ts"
import {
  GroupLink,
  PersonLink,
  groupsFor,
  isSuspicious,
  plan,
  profileFor,
  type Here,
  type Plan,
  Step,
  type Snapshot,
  type StepOf,
} from "./DirectoryPlan.ts"
import { searchesFor, snapshotFrom } from "./DirectorySnapshot.ts"

const ALL = "all"

const AFTER_START = "10 seconds"

export class DirectoryUnavailable extends Schema.TaggedError<
  DirectoryUnavailable,
  { readonly brand: unique symbol }
>()("DirectoryUnavailable", { reason: Schema.String, cause: Schema.Defect() }) {
  override get message() {
    return this.reason
  }
}

const isUnavailable = Schema.is(DirectoryUnavailable)

const reasonIn = (error: { readonly message: string }): string => error.message

const unavailable = Effect.mapError((error: { readonly message: string }) =>
  isUnavailable(error)
    ? error
    : new DirectoryUnavailable({ reason: reasonIn(error), cause: error }),
)

const isGroupStep = ({ _tag }: Step): boolean => _tag === "AddGroup" || _tag === "RenameGroup"

export class DirectorySync extends Context.Service<
  DirectorySync,
  {
    readonly isOn: boolean
    readonly preview: Effect.Effect<Plan, DirectoryUnavailable>
    readonly run: Effect.Effect<Plan, DirectoryUnavailable>
  }
>()("@effect-oidc/product/DirectorySync") {
  static readonly layerOff = Layer.sync(DirectorySync, () => {
    const off = Effect.suspend(
      () => new DirectoryUnavailable({ reason: "no directory is set up", cause: "off" }),
    )

    return DirectorySync.of({ isOn: false, preview: off, run: off })
  })

  static readonly layer = (settings: DirectorySettings) =>
    Layer.effect(
      DirectorySync,
      Effect.gen(function* () {
        const audit = yield* AuditLog
        const directory = yield* Directory
        const groups = yield* Groups
        const signOut = yield* SignOut
        const users = yield* Users
        const personLinks = yield* Table.make("directory-people", PersonLink)
        const oneAtATime = yield* Semaphore.make(1)
        const groupLinks = yield* Table.make("directory-groups", GroupLink)

        const keepPerson = (link: PersonLink) =>
          personLinks.put(link.directory, link, { tags: [ALL] })

        const keepGroup = (link: GroupLink) => groupLinks.put(link.directory, link, { tags: [ALL] })

        const look = Effect.gen(function* () {
          const here: Here = {
            users: yield* users.list,
            groups: yield* groups.list,
            people: yield* personLinks.tagged(ALL),
            groupLinks: yield* groupLinks.tagged(ALL),
          }

          return here
        })

        const readDirectory = Effect.gen(function* () {
          const [people = [], found = []] = yield* directory.search(searchesFor(settings))

          return snapshotFrom(settings, people, found)
        })

        const checked = Effect.fnUntraced(function* (snapshot: Snapshot) {
          const here = yield* look
          if (isSuspicious(here, snapshot))
            return yield* new DirectoryUnavailable({
              reason: "the directory has nobody in it, so nothing was changed",
              cause: "empty",
            })

          return here
        })

        const changed = (account: PersonLink["account"]) =>
          audit.append(AuditEvent.cases.AccountSynced.make({}), account, fromInside)

        const addGroup = Effect.fnUntraced(function* ({ group }: StepOf<"AddGroup">) {
          const made = yield* groups.create(group.name, {})

          return yield* keepGroup({ directory: group.id, group: made.id })
        })

        const addPerson = Effect.fnUntraced(function* (
          { person }: StepOf<"AddPerson">,
          here: Here,
        ) {
          const user = yield* users.create({
            ...person.details,
            admin: Option.getOrElse(person.isAdmin, () => false),
            disabled: false,
            groups: groupsFor(here, { groups: [] }, person),
            claims: {},
          })
          yield* keepPerson({ directory: person.id, account: user.id, isAway: false })

          return yield* changed(user.id)
        })

        const updatePerson = Effect.fnUntraced(function* (
          { person, user }: StepOf<"UpdatePerson">,
          here: Here,
        ) {
          const updated = yield* users.update(user.id, profileFor(here, user, person))
          yield* updated.disabled ? signOut.disabled(user.id) : signOut.fromLostApps(updated)
          yield* keepPerson({ directory: person.id, account: user.id, isAway: false })

          return yield* changed(user.id)
        })

        const disablePerson = Effect.fnUntraced(function* ({
          link,
          user,
        }: StepOf<"DisablePerson">) {
          yield* users.update(user.id, { ...user, disabled: true })
          yield* signOut.disabled(user.id)
          yield* keepPerson({ ...link, isAway: !user.disabled })

          return yield* changed(user.id)
        })

        const apply = (step: Step, here: Here) =>
          Step.$match(step, {
            AddGroup: addGroup,
            RenameGroup: ({ group, name }) => groups.update({ ...group, name }),
            AddPerson: (adding) => addPerson(adding, here),
            UpdatePerson: (updating) => updatePerson(updating, here),
            DisablePerson: disablePerson,
          })

        const applyAll = Effect.fnUntraced(function* (steps: ReadonlyArray<Step>, here: Here) {
          const failures = yield* Effect.forEach(steps, (step) =>
            apply(step, here).pipe(
              Effect.as<ReadonlyArray<string>>([]),
              Effect.catchTag(["GroupNameTaken", "NameTaken", "NoSuchUser"], (error) =>
                Effect.succeed([`a step was skipped: ${error.message}`]),
              ),
            ),
          )

          return failures.flat()
        })

        const preview = Effect.gen(function* () {
          const snapshot = yield* readDirectory
          const here = yield* checked(snapshot)

          return plan(here, snapshot)
        }).pipe(unavailable, Effect.withSpan("DirectorySync.preview"))

        const run = Effect.gen(function* () {
          const snapshot = yield* readDirectory
          const before = yield* checked(snapshot)
          const first = plan(before, snapshot)
          const groupSteps = first.steps.filter(isGroupStep)
          const groupNotes = yield* applyAll(groupSteps, before)
          const here = yield* look
          const second = plan(here, snapshot)
          const personSteps = second.steps.filter((step) => !isGroupStep(step))
          const personNotes = yield* applyAll(personSteps, here)
          const done: Plan = {
            steps: [...groupSteps, ...personSteps],
            notes: [...second.notes, ...groupNotes, ...personNotes],
          }

          return done
        }).pipe(unavailable, oneAtATime.withPermit, Effect.withSpan("DirectorySync.run"))

        yield* run.pipe(
          Effect.catch((error) => Effect.logError(error)),
          Effect.repeat(Schedule.spaced(settings.every)),
          Effect.delay(AFTER_START),
          Effect.forkScoped,
        )

        return DirectorySync.of({ isOn: true, preview, run })
      }),
    )
}
