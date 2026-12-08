/**
 * Lessgravity 2-digit versioning scheme: `MAJOR.MINOR` (e.g. `2.0`, `2.1`).
 *
 * - First number (`MAJOR`): protocol / compatibility epoch. Client and server with
 *   the same MAJOR version are guaranteed compatible. A mismatch triggers auto-update
 *   to the latest common MAJOR release.
 * - Second number (`MINOR`): incremental improvements / bugfixes that do NOT break
 *   cross-compatibility and do NOT force an update.
 */
export const ENGINE_VERSION = "2.21"

export interface ParsedVersion {
  major: number
  minor: number
  display: string
  raw: string
}

export function parseTwoDigitVersion(raw: string | null | undefined): ParsedVersion {
  const cleaned = String(raw || "0.0").trim().replace(/^v/i, "")
  const m = /^(\d+)(?:\.(\d+))?/.exec(cleaned)
  const major = m ? Number(m[1]) : 0
  const minor = m && m[2] !== undefined ? Number(m[2]) : 0
  return {
    major: Number.isFinite(major) ? major : 0,
    minor: Number.isFinite(minor) ? minor : 0,
    display: `${Number.isFinite(major) ? major : 0}.${Number.isFinite(minor) ? minor : 0}`,
    raw: String(raw || ""),
  }
}

export function formatTwoDigitVersion(raw: string | null | undefined): string {
  return parseTwoDigitVersion(raw).display
}

export function compareTwoDigitVersions(a: string, b: string): -1 | 0 | 1 {
  const pa = parseTwoDigitVersion(a)
  const pb = parseTwoDigitVersion(b)
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1
  return 0
}

/**
 * Compatibility rule: ONLY the first digit (MAJOR) defines compatibility.
 */
export function areVersionsCompatible(clientVersion: string, serverVersion: string): boolean {
  const c = parseTwoDigitVersion(clientVersion)
  const s = parseTwoDigitVersion(serverVersion)
  return c.major === s.major
}

/**
 * Picks the highest common compatible release pair (same MAJOR, highest available MINOR for each).
 */
export function findLatestCommonRelease(
  clientVersions: string[],
  serverVersions: string[]
): { major: number; clientVersion: string; serverVersion: string } | null {
  const clientByMajor = new Map<number, ParsedVersion>()
  for (const v of clientVersions) {
    const p = parseTwoDigitVersion(v)
    if (p.major <= 0) continue
    const prev = clientByMajor.get(p.major)
    if (!prev || p.minor > prev.minor) clientByMajor.set(p.major, p)
  }
  const serverByMajor = new Map<number, ParsedVersion>()
  for (const v of serverVersions) {
    const p = parseTwoDigitVersion(v)
    if (p.major <= 0) continue
    const prev = serverByMajor.get(p.major)
    if (!prev || p.minor > prev.minor) serverByMajor.set(p.major, p)
  }
  const commonMajors = Array.from(clientByMajor.keys())
    .filter((m) => serverByMajor.has(m))
    .sort((a, b) => b - a)
  if (commonMajors.length === 0) return null
  const bestMajor = commonMajors[0]
  return {
    major: bestMajor,
    clientVersion: clientByMajor.get(bestMajor)!.display,
    serverVersion: serverByMajor.get(bestMajor)!.display,
  }
}
