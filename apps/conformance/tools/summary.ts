import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Array, DateTime, Effect, FileSystem } from "effect"
import { listed } from "./Listed.ts"
import { read, RESULTS, type Report } from "./Report.ts"

const REPOSITORY = "https://github.com/SeeThruHead/effect-oidc"

const columns = ["PASSED", "WARNING", "REVIEW", "SKIPPED"]

const intro = `# Conformance results

What the OpenID Foundation's conformance suite made of \`apps/conformance\`, a deployment made for it. This is not a
certification, which is a submission to the Foundation that has not been made. CI runs every plan here, from the list in
\`apps/conformance/suite/plans.json\`, and a test fails if a plan is listed in one place and not in the other. Each row
says the commit it is of, when it ran and, where CI ran it, the run.

- **Passed**: the suite checked the whole test by itself and found nothing wrong.
- **Warning**: the suite finished the test and found something that it advises against or does not know, but does not
  call a failure. CI does not stop for it.
- **Review**: the part that the suite can check was right, and then the test shows a page that a person has to judge.
  The suite cannot say whether the page is right, so this is not a pass yet. The pages in \`review\` were photographed by
  hand at an earlier commit, and nobody outside the project has judged them.
- **Skipped**: the suite did not run the test, because it is about something this deployment does not offer. It says
  nothing for or against.
- **Failed**: anything else. CI stops for it.

The FAPI-CIBA plans run with Caddy in front, which asks for client certificates and passes them on. It also answers with
\`x-fapi-interaction-id\`, which FAPI 1 asks of a resource server; \`/userinfo\` stands in for one there.

| Plan | Suite | Passed | Warning | Review | Skipped | Failed | Commit | Date | Run |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
`

const others = `
## Every test that is not a plain pass

| Plan | Result | Test | What the suite said |
| --- | --- | --- | --- |
`

type Read = { readonly name: string; readonly report: Report }

const shownRun = ({ run }: Report): string => (run === undefined ? "by hand" : `[run](${run})`)

const shownCommit = ({ commit }: Report): string =>
  `[${commit.slice(0, 7)}](${REPOSITORY}/commit/${commit})`

const row = ({ name, report }: Read): string => {
  const { modules, suite } = report
  const counts = columns.map((column) => modules.filter(({ result }) => result === column).length)
  const failed = modules.filter(({ result }) => !columns.includes(result)).length
  const source = [shownCommit(report), DateTime.formatIsoDateUtc(report.date), shownRun(report)]

  return `| ${[name, suite, ...counts, failed, ...source].join(" | ")} |\n`
}

const remarks = ({ name, report }: Read): ReadonlyArray<string> =>
  Array.dedupe(
    report.modules
      .filter(({ result }) => result !== "PASSED")
      .map(({ findings, module, result }) =>
        [name, result.toLowerCase(), module, findings.map(({ message }) => message).join(" ")].join(
          " | ",
        ),
      ),
  ).map((line) => `| ${line} |\n`)

const program = Effect.gen(function* () {
  const files = yield* FileSystem.FileSystem
  const plans = yield* listed
  const reports = yield* Effect.forEach(plans, ({ name }) =>
    Effect.map(read(name), (report) => ({ name, report })),
  )
  const rows = reports.map(row).join("")
  const lines = reports.flatMap(remarks).join("")

  yield* files.writeFileString(`${RESULTS}/README.md`, `${intro}${rows}${others}${lines}`)
})

BunRuntime.runMain(program.pipe(Effect.provide(BunServices.layer)))
