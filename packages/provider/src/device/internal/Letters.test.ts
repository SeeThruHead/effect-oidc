import { assert, describe, it } from "@effect/vitest"
import { lettersFrom } from "./Letters.ts"

const everyByte = Array.from({ length: 256 }, (_, byte) => byte)

const letterOf = (byte: number): string => lettersFrom(Uint8Array.from([byte]))

describe("the letters of a code", () => {
  it("are each as likely as any other", () => {
    const letters = everyByte.map(letterOf).filter((letter) => letter !== "")
    const counts = Map.groupBy(letters, (letter) => letter)

    assert.strictEqual(counts.size, 20)
    assert.isTrue([...counts.values()].every((same) => same.length === 12))
  })

  it("are none for the bytes that would make some likelier", () => {
    assert.strictEqual(lettersFrom(Uint8Array.from(everyByte.slice(240))), "")
    assert.strictEqual(letterOf(239), "Z")
  })

  it("are eight, in the order of the bytes", () => {
    assert.strictEqual(lettersFrom(Uint8Array.from([255, 0, 1, 2, 3, 4, 5, 6, 7, 8])), "BCDFGHJK")
  })
})
