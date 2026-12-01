const LETTERS = "BCDFGHJKLMNPQRSTVWXZ"

const CODE_LENGTH = 8

const UNBIASED_BELOW = 240

export const lettersFrom = (bytes: Uint8Array): string =>
  Array.from(bytes)
    .filter((byte) => byte < UNBIASED_BELOW)
    .slice(0, CODE_LENGTH)
    .map((byte) => LETTERS.charAt(byte % LETTERS.length))
    .join("")
