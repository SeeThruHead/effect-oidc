import { AccountId, ClientId } from "@effect-oidc/provider/identifier/Ids"
import { assert, layer } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { exportText } from "../src/audit/AuditExport.ts"
import { AuditEntry, AuditEvent, AuditLog } from "../src/audit/AuditLog.ts"
import * as Domain from "./Domain.ts"

const decodeLine = Schema.decodeEffect(Schema.fromJsonString(Schema.toCodecJson(AuditEntry)))

layer(Domain.layer)("the audit export", (it) => {
  it.effect("has a line for each entry, even where an agent has line breaks", () =>
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const ada = AccountId.make("ada")
      const from = { address: "192.0.2.1", agent: 'one\ntwo,"three"' }
      yield* audit.append(AuditEvent.cases.SignedIn.make({ method: "passkey" }), ada, from)
      yield* audit.append(
        AuditEvent.cases.AppRefused.make({ client: ClientId.make("app") }),
        ada,
        from,
      )
      yield* audit.append(
        AuditEvent.cases.SignInFailed.make({ reason: "passkey" }),
        undefined,
        from,
      )
      const entries = yield* audit.all
      const text = yield* exportText(entries)
      const lines = text.trimEnd().split("\n")
      const read = yield* Effect.forEach(lines, (line) => decodeLine(line))
      const none = yield* exportText([])

      assert.strictEqual(lines.length, 3)
      assert.deepStrictEqual(read, entries)
      assert.strictEqual(none, "")
    }),
  )
})
