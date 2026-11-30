const shortened = (type: string): string => type.toLowerCase().replace(/^application\//, "")

export const isType = (given: string | undefined, wanted: string): boolean =>
  given !== undefined && shortened(given) === shortened(wanted)
