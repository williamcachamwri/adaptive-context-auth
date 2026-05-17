export type CanonicalValue = null | boolean | number | string | CanonicalValue[] | { [key: string]: CanonicalValue };

function canonicalizeValue(input: CanonicalValue): CanonicalValue {
  if (input === null || typeof input !== "object") {
    return input;
  }

  if (Array.isArray(input)) {
    return input.map((item) => canonicalizeValue(item));
  }

  const output: { [key: string]: CanonicalValue } = {};
  const keys = Object.keys(input).sort();
  for (const key of keys) {
    output[key] = canonicalizeValue((input as Record<string, CanonicalValue>)[key]!);
  }
  return output;
}

export function canonicalizeJson(input: CanonicalValue): string {
  return JSON.stringify(canonicalizeValue(input));
}
