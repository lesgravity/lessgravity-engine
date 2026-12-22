import dns from "node:dns"
import { isIP } from "node:net"

interface CacheEntry {
  addresses: string[]
  expiresAt: number
  resolver: string
}

export interface DohLookupResult {
  hostname: string
  addresses: string[]
  resolver: string
  cached: boolean
  latencyMs: number
}

export class DohResolver {
  private readonly cache = new Map<string, CacheEntry>()

  clearCache(): void {
    this.cache.clear()
  }

  async resolve(
    hostname: string,
    options: { dohServers: string[]; forceIpv4: boolean; timeoutMs?: number }
  ): Promise<DohLookupResult> {
    if (isIP(hostname)) {
      return { hostname, addresses: [hostname], resolver: "literal", cached: true, latencyMs: 0 }
    }

    const cacheKey = `${hostname}:${options.forceIpv4 ? "v4" : "any"}`
    const cached = this.cache.get(cacheKey)
    if (cached && cached.expiresAt > Date.now()) {
      return {
        hostname,
        addresses: cached.addresses,
        resolver: cached.resolver,
        cached: true,
        latencyMs: 0,
      }
    }

    const started = Date.now()
    const timeoutMs = options.timeoutMs ?? 4000

    for (const server of options.dohServers) {
      try {
        const url = new URL(server)
        url.searchParams.set("name", hostname)
        url.searchParams.set("type", "A")

        const controller = new AbortController()
        const timer = setTimeout(() => controller.abort(), timeoutMs)
        try {
          const res = await fetch(url.toString(), {
            headers: { Accept: "application/dns-json" },
            signal: controller.signal,
          })
          if (!res.ok) continue
          const data = (await res.json()) as {
            Status?: number
            Answer?: Array<{ type: number; data: string; TTL?: number }>
          }
          if (data.Status !== 0 || !Array.isArray(data.Answer)) continue

          const ips = data.Answer.filter((a) => a.type === 1 && isIP(a.data) === 4).map((a) => a.data)
          if (ips.length === 0) continue

          const minTtl = Math.max(
            30,
            Math.min(600, ...data.Answer.map((a) => (typeof a.TTL === "number" ? a.TTL : 120)))
          )
          this.cache.set(cacheKey, {
            addresses: ips,
            expiresAt: Date.now() + minTtl * 1000,
            resolver: server,
          })

          return {
            hostname,
            addresses: ips,
            resolver: server,
            cached: false,
            latencyMs: Date.now() - started,
          }
        } finally {
          clearTimeout(timer)
        }
      } catch {
        // try next server
      }
    }

    const lookupOnce = () =>
      new Promise<string[]>((resolvePromise, reject) => {
        dns.lookup(hostname, { family: options.forceIpv4 ? 4 : 0, all: true }, (err, results) => {
          if (err) return reject(err)
          resolvePromise(results.map((r) => r.address))
        })
      })

    let addresses: string[]
    try {
      addresses = await lookupOnce()
    } catch (firstErr) {
      const code = (firstErr as NodeJS.ErrnoException | undefined)?.code || ""
      if (code === "ENOTFOUND" || code === "EAI_AGAIN" || code === "EAI_NONAME") {
        await new Promise((r) => setTimeout(r, 150))
        addresses = await lookupOnce()
      } else {
        throw firstErr
      }
    }

    this.cache.set(cacheKey, {
      addresses,
      expiresAt: Date.now() + 60_000,
      resolver: "system",
    })

    return {
      hostname,
      addresses,
      resolver: "system",
      cached: false,
      latencyMs: Date.now() - started,
    }
  }

  createLookupFn(options: { dohServers: string[]; forceIpv4: boolean; dohEnabled: boolean }) {
    return (
      hostname: string,
      lookupOptions: unknown,
      callbackArg?: unknown
    ) => {
      const cb = (typeof lookupOptions === "function" ? lookupOptions : callbackArg) as (
        err: NodeJS.ErrnoException | null,
        address: string | dns.LookupAddress[],
        family?: number
      ) => void
      const opts = (typeof lookupOptions === "function" ? {} : (lookupOptions as dns.LookupOptions)) || {}
      const wantAll = Boolean("all" in opts && opts.all)

      const fallbackSystem = (attempt = 0) => {
        const handleErr = (err: NodeJS.ErrnoException | null, retryFn: () => void) => {
          const code = err?.code || ""
          if (attempt === 0 && (code === "ENOTFOUND" || code === "EAI_AGAIN" || code === "EAI_NONAME")) {
            setTimeout(retryFn, 150)
            return true
          }
          return false
        }
        if (wantAll) {
          dns.lookup(
            hostname,
            { ...opts, all: true, family: options.forceIpv4 ? 4 : opts.family },
            (err, addresses) => {
              if (handleErr(err, () => fallbackSystem(1))) return
              cb(err, addresses)
            }
          )
        } else {
          dns.lookup(
            hostname,
            { ...opts, all: false, family: options.forceIpv4 ? 4 : opts.family },
            (err, address, family) => {
              if (handleErr(err, () => fallbackSystem(1))) return
              cb(err, address, family)
            }
          )
        }
      }

      if (!options.dohEnabled) {
        fallbackSystem()
        return
      }

      this.resolve(hostname, { dohServers: options.dohServers, forceIpv4: options.forceIpv4 })
        .then((res) => {
          const ip = res.addresses[0]
          if (!ip) {
            cb(new Error(`DoH returned no IP for ${hostname}`), "", 4)
            return
          }
          const family = isIP(ip) === 6 ? 6 : 4
          if (wantAll) {
            cb(
              null,
              res.addresses.map((address) => ({
                address,
                family: isIP(address) === 6 ? 6 : 4,
              }))
            )
          } else {
            cb(null, ip, family)
          }
        })
        .catch(() => fallbackSystem())
    }
  }
}
