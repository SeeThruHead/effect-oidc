const { PACKAGE = "provider", SUBJECT } = process.env

const source = [`packages/${PACKAGE}/src`, ...(SUBJECT === undefined ? [] : [SUBJECT])].join("/")

const script = SUBJECT === undefined ? "test" : "test:subject"

const report = [PACKAGE, ...(SUBJECT === undefined ? [] : [SUBJECT])].join("-")

export default {
  testRunner: "command",
  commandRunner: {
    command: `cd packages/${PACKAGE} && bun run --silent ${script} --coverage.enabled=false --bail=1 --reporter=dot`,
  },
  tsconfigFile: "none.json",
  mutate: [`${source}/**/*.ts`, "!**/*.test.ts", "!**/index.ts", "!**/testing/**"],
  mutator: { excludedMutations: ["StringLiteral"] },
  ignorePatterns: ["apps", "conformance-results", "docs", "specs"],
  concurrency: 4,
  reporters: ["clear-text", "json"],
  jsonReporter: { fileName: `reports/${report}.json` },
  clearTextReporter: { allowColor: false, allowEmojis: false, logTests: false, reportTests: false },
  tempDirName: ".stryker-tmp",
  timeoutMS: 20_000,
}
