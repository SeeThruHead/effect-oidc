import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Effect, FileSystem, Schema } from "effect"

const RESULTS = "../../conformance-results"

const plans = [
  "basic",
  "config",
  "dynamic",
  "implicit",
  "hybrid",
  "rp-initiated-logout",
  "backchannel-rp-initiated-logout",
  "frontchannel-rp-initiated-logout",
  "session-management",
  "fapi2-security-profile",
  "fapi2-message-signing",
  "fapi-ciba-poll",
  "fapi-ciba-ping",
]

const decodeReport = Schema.decodeEffect(
  Schema.fromJsonString(
    Schema.Struct({
      suite: Schema.String,
      modules: Schema.Array(Schema.Struct({ result: Schema.String })),
    }),
  ),
)

const columns = ["PASSED", "WARNING", "REVIEW", "SKIPPED"]

const intro = `# Conformance results

Results of the OpenID Foundation conformance suite against \`apps/conformance\`, written by \`bun run suite <plan>\` there
and collected by \`bun run suite:summary\`.

\`REVIEW\` means the automated part passed and the suite wants a person to look at a screenshot of the page shown. The
formal certification asks for those screenshots. \`SKIPPED\` means the feature is optional and not offered.

The FAPI-CIBA plans run with Caddy in front, which asks for client certificates and passes them on. It also answers with
\`x-fapi-interaction-id\`, which FAPI 1 asks of a resource server; \`/userinfo\` stands in for one there.

| Plan | Suite | Passed | Warning | Review | Skipped | Failed |
| --- | --- | --- | --- | --- | --- | --- |
`

const row = Effect.fnUntraced(function* (plan: string) {
  const files = yield* FileSystem.FileSystem
  const text = yield* files.readFileString(`${RESULTS}/${plan}.json`)
  const { modules, suite } = yield* decodeReport(text)
  const counts = columns.map((name) => modules.filter(({ result }) => result === name).length)
  const failed = modules.filter(({ result }) => !columns.includes(result)).length

  return `| ${[plan, suite, ...counts, failed].join(" | ")} |\n`
})

const program = Effect.gen(function* () {
  const files = yield* FileSystem.FileSystem
  const rows = yield* Effect.forEach(plans, row)

  yield* files.writeFileString(`${RESULTS}/README.md`, `${intro}${rows.join("")}`)
})

BunRuntime.runMain(program.pipe(Effect.provide(BunServices.layer)))
