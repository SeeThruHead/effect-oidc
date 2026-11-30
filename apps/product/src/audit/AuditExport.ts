import { Effect, Layer, Schema } from "effect"
import { HttpServerResponse } from "effect/http"
import { makeAdminGuard } from "../admin/AdminGuard.ts"
import { AuditEntry, AuditLog } from "./AuditLog.ts"

const encodeLine = Schema.encodeEffect(Schema.fromJsonString(Schema.toCodecJson(AuditEntry)))

export const exportText = Effect.fn("AuditExport.text")(function* (
  entries: ReadonlyArray<AuditEntry>,
) {
  const lines = yield* Effect.forEach(entries, (entry) => encodeLine(entry))

  return lines.map((line) => `${line}\n`).join("")
}, Effect.orDie)

const headers = {
  "cache-control": "no-store",
  "content-disposition": 'attachment; filename="audit.ndjson"',
  "x-content-type-options": "nosniff",
}

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const audit = yield* AuditLog
    const guard = yield* makeAdminGuard

    yield* guard.view(
      "/admin/audit.ndjson",
      audit.all.pipe(
        Effect.flatMap(exportText),
        Effect.map((text) =>
          HttpServerResponse.text(text, { contentType: "application/x-ndjson", headers }),
        ),
      ),
    )
  }),
)
