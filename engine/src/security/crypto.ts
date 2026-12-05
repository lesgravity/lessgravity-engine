import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from "node:crypto"

export class CryptoVault {
  private readonly key: Buffer

  constructor(secret: string) {
    this.key = scryptSync(secret, "lessgravity-engine-salt-v1", 32)
  }

  encrypt(plaintext: string): string {
    const iv = randomBytes(12)
    const cipher = createCipheriv("aes-256-gcm", this.key, iv)
    const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()])
    const tag = cipher.getAuthTag()
    return `v1:${iv.toString("base64")}:${tag.toString("base64")}:${encrypted.toString("base64")}`
  }

  decrypt(payload: string): string {
    if (!payload) return ""
    if (!payload.startsWith("v1:")) return payload
    const parts = payload.split(":")
    if (parts.length !== 4) throw new Error("Invalid encrypted payload format")
    const iv = Buffer.from(parts[1], "base64")
    const tag = Buffer.from(parts[2], "base64")
    const data = Buffer.from(parts[3], "base64")
    const decipher = createDecipheriv("aes-256-gcm", this.key, iv)
    decipher.setAuthTag(tag)
    return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8")
  }

  /**
   * Like `decrypt`, but returns `fallback` instead of crashing the server if a stored row
   * was encrypted under a different key or is corrupted.
   */
  decryptSafe(payload: string, fallback = ""): string {
    if (!payload) return fallback
    try {
      return this.decrypt(payload)
    } catch {
      return fallback
    }
  }

  encryptJson<T>(value: T): string {
    return this.encrypt(JSON.stringify(value))
  }

  decryptJson<T>(payload: string, fallback: T): T {
    if (!payload) return fallback
    try {
      return JSON.parse(this.decrypt(payload)) as T
    } catch {
      return fallback
    }
  }
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex")
}

export function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8")
  const bufB = Buffer.from(b, "utf8")
  if (bufA.length !== bufB.length) return false
  return timingSafeEqual(bufA, bufB)
}

export function generateId(prefix: string): string {
  return `${prefix}_${randomBytes(8).toString("hex")}`
}

export function generateUserApiKey(): { plaintext: string; prefix: string; hash: string } {
  const secret = randomBytes(24).toString("hex")
  const plaintext = `lg_usr_${secret}`
  return {
    plaintext,
    prefix: plaintext.slice(0, 15),
    hash: sha256Hex(plaintext),
  }
}
