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
  /** Benches DoH servers that failed or timed out for 10 minutes so requests never pay dead-server stalls. */
  private readonly failedServers = new Map<string, number>()
  private static readonly DOH_SERVER_BENCH_MS = 10 * 60_000

  clearCache(): void {
    this.cache.clear()
    this.failedServers.clear()
  }

  private getEligibleServers(servers: string[]): string[] {
    const now = Date.now()
    const eligible: string[] = []
    for (const s of servers) {
      const benchedUntil = this.failedServers.get(s)
      if (!benchedUntil || benchedUntil <= now) {
        if (benchedUntil) this.failedServers.delete(s)
        eligible.push(s)
      }
    }
    return eligible.length > 0 ? eligible : servers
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
    const timeoutMs = options.timeoutMs ?? 1_500
    const servers = this.getEligibleServers(options.dohServers)

    if (servers.length > 0) {
      const controllers: AbortController[] = []
      const raceTasks = servers.map(async (server) => {
        const controller = new AbortController()
        controllers.push(controller)
        const timer = setTimeout(() => controller.abort(), timeoutMs)
        try {
          const url = new URL(server)
          url.searchParams.set("name", hostname)
          url.searchParams.set("type", "A")
          const res = await fetch(url.toString(), {
            headers: { Accept: "application/dns-json" },
            signal: controller.signal,
          })
          if (!res.ok) {
            this.failedServers.set(server, Date.now() + DohResolver.DOH_SERVER_BENCH_MS)
            throw new Error(`DoH HTTP ${res.status}`)
          }
          const data = (await res.json()) as {
            Status?: number
            Answer?: Array<{ type: number; data: string; TTL?: number }>
          }
          if (data.Status !== 0 || !Array.isArray(data.Answer)) {
            throw new Error("DoH invalid answer")
          }
          const ips = data.Answer.filter((a) => a.type === 1 && isIP(a.data) === 4).map((a) => a.data)
          if (ips.length === 0) {
            throw new Error("DoH empty A records")
          }
          const minTtl = Math.max(
            30,
            Math.min(600, ...data.Answer.map((a) => (typeof a.TTL === "number" ? a.TTL : 120)))
          )
          this.failedServers.delete(server)
          return { server, ips, minTtl }
        } catch (err) {
          this.failedServers.set(server, Date.now() + DohResolver.DOH_SERVER_BENCH_MS)
          throw err
        } finally {
          clearTimeout(timer)
        }
      })

      try {
        const winner = await Promise.any(raceTasks)
        for (const ac of controllers) {
          try {
            ac.abort()
          } catch {
            // ignore
          }
        }
        this.cache.set(cacheKey, {
          addresses: winner.ips,
          expiresAt: Date.now() + winner.minTtl * 1000,
          resolver: winner.server,
        })
        return {
          hostname,
          addresses: winner.ips,
          resolver: winner.server,
          cached: false,
          latencyMs: Date.now() - started,
        }
      } catch {
        // All DoH servers failed or timed out — fall through to system DNS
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
      expiresAt: Date.now() + 300_000,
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
