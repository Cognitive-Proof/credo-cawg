/** RFC 8785 JSON Canonicalization Scheme for JSON values: object keys sorted by UTF-16 code units (JavaScript's
 *  default sort), everything else as `JSON.stringify` writes it (ECMAScript number and string serialization). */
export function jcs(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    const text = JSON.stringify(value)
    if (text === undefined) throw new Error('JCS: value is not JSON')
    return text
  }
  if (Array.isArray(value)) return `[${value.map(jcs).join(',')}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${jcs(v)}`).join(',')}}`
}

/** Whether two JSON values are the same, whatever their key order. */
export const sameJson = (a: unknown, b: unknown) => a !== undefined && b !== undefined && jcs(a) === jcs(b)
