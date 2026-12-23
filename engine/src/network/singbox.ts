import { spawn, execFileSync, type ChildProcess } from "node:child_process"
import { mkdirSync, writeFileSync } from "node:fs"
import { createConnection } from "node:net"
import { totalmem } from "node:os"
import { resolve } from "node:path"
import type { EngineEnv } from "../config/env.js"

export type ProxyProtocol =
  | "http"
  | "https"
  | "socks5"
  | "vless"
  | "vmess"
  | "shadowsocks"
  | "trojan"
  | "hysteria2"

export interface ParsedProxyUri {
  name: string
  protocol: ProxyProtocol
  host: string
  port: number
  country?: string
  rawUri: string
  singboxOutbound?: Record<string, unknown>
  xrayOutbound?: Record<string, unknown>
  xrayOutbounds?: Array<Record<string, unknown>>
}

export function isSingboxProtocol(protocol: string): boolean {
  return ["vless", "vmess", "shadowsocks", "trojan", "hysteria2"].includes(protocol)
}

const COUNTRY_NAME_PATTERNS: Array<[RegExp, string]> = [
  [/герман|germany|frankfurt|berlin/i, "DE"],
  [/(?<![A-Za-z])DE(?![A-Za-z])/, "DE"],
  [/нидерланд|голлан|netherlands|amsterdam|(?<![A-Za-z])nl(?![A-Za-z])/i, "NL"],
  [/польш|poland|warsaw|(?<![A-Za-z])pl(?![A-Za-z])/i, "PL"],
  [/сша|америк|usa|united\s*states|new\s*york|dallas|ashburn/i, "US"],
  [/(?<![A-Za-z])US(?![A-Za-z])/, "US"],
  [/швец|sweden|stockholm/i, "SE"],
  [/(?<![A-Za-z])SE(?![A-Za-z])/, "SE"],
  [/франц|france|paris|(?<![A-Za-z])fr(?![A-Za-z])/i, "FR"],
  [/румын|romania|bucharest/i, "RO"],
  [/(?<![A-Za-z])RO(?![A-Za-z])/, "RO"],
  [/болгар|bulgaria|sofia|(?<![A-Za-z])bg(?![A-Za-z])/i, "BG"],
  [/македон|macedonia|skopje|(?<![A-Za-z])mk(?![A-Za-z])/i, "MK"],
  [/росси|russia|moscow|spb|(?<![A-Za-z])ru(?![A-Za-z])/i, "RU"],
  [/инди|india|mumbai/i, "IN"],
  [/(?<![A-Za-z])IN(?![A-Za-z])/, "IN"],
  [/гонконг|hong\s*kong|(?<![A-Za-z])hk(?![A-Za-z])/i, "HK"],
  [/финлянд|finland|helsinki|(?<![A-Za-z])fi(?![A-Za-z])/i, "FI"],
  [/великобрит|англия|лондон|united\s*kingdom|london|(?<![A-Za-z])uk(?![A-Za-z])|(?<![A-Za-z])gb(?![A-Za-z])/i, "GB"],
  [/сингапур|singapore|(?<![A-Za-z])sg(?![A-Za-z])/i, "SG"],
  [/япон|japan|tokyo|(?<![A-Za-z])jp(?![A-Za-z])/i, "JP"],
  [/турц|turkey|istanbul/i, "TR"],
  [/(?<![A-Za-z])TR(?![A-Za-z])/, "TR"],
  [/канад|canada|toronto/i, "CA"],
  [/(?<![A-Za-z])CA(?![A-Za-z])/, "CA"],
  [/швейцар|switzerland|zurich|(?<![A-Za-z])ch(?![A-Za-z])/i, "CH"],
  [/австри|austria|vienna/i, "AT"],
  [/(?<![A-Za-z])AT(?![A-Za-z])/, "AT"],
  [/латви|latvia|riga|(?<![A-Za-z])lv(?![A-Za-z])/i, "LV"],
  [/литв|lithuania|vilnius|(?<![A-Za-z])lt(?![A-Za-z])/i, "LT"],
  [/эстон|estonia|tallinn|(?<![A-Za-z])ee(?![A-Za-z])/i, "EE"],
  [/чехи|czech|prague|(?<![A-Za-z])cz(?![A-Za-z])/i, "CZ"],
  [/испан|spain|madrid/i, "ES"],
  [/(?<![A-Za-z])ES(?![A-Za-z])/, "ES"],
  [/итал|italy|milan/i, "IT"],
  [/(?<![A-Za-z])IT(?![A-Za-z])/, "IT"],
  [/казахстан|kazakhstan|(?<![A-Za-z])kz(?![A-Za-z])/i, "KZ"],
]

const HARD_AUTO_ROUTER_NAME_RE =
  /\b(?:auto(?:[-_\s]?(?:route|router|select|switch|balance|best|smart|fastest|vpn|pick|server|node))?|balanc(?:e|er|ing)|load[-_\s]?balanc\w*|anycast|rotat(?:e|ing|ion)|random|multi[-_\s]?(?:hop|region|country)|all[-_\s]?countries|round[-_\s]?robin|failover|fallback)\b|(?:^|[^а-яёa-z])(?:авто(?:выбор|роутер|роут|маршрут|баланс|подбор|смен|переключ|сервер|узел)?|балансир\w*|случайн\w*|ротац\w*|все\s*стран\w*|микс)(?:$|[^а-яёa-z])/iu

const SOFT_AUTO_ROUTER_NAME_RE =
  /\b(?:fastest|lowest[-_\s]?ping|optimal|smart|best|global|worldwide|europe|eu)\b|(?:^|[^а-яёa-z])(?:быстр\w*|лучш\w*|оптимальн\w*|умн\w*|глобальн\w*|европ\w*)(?:$|[^а-яёa-z])|[🌐🌍🌎🌏🔀🔄]|🇪🇺/iu

/**
 * Returns `true` when a node label explicitly describes an auto-router / balancer / multi-region node,
 * or lacks any pinned country label while using a soft generic name.
 */
export function isAutoRouterProxyName(name: string): boolean {
  const clean = String(name || "").trim()
  if (!clean) return false
  if (HARD_AUTO_ROUTER_NAME_RE.test(clean)) return true
  if (!detectCountryFromName(clean) && SOFT_AUTO_ROUTER_NAME_RE.test(clean)) return true
  return false
}

/**
 * Returns `true` when a proxy node is an auto-router / load balancer or a subscription node whose
 * declared name has no deterministic single country (which could dynamically hop countries/IPs).
 */
export function isAutoRouterProxy(proxy: {
  name: string
  country?: string | null
  tags?: string[]
  subscriptionId?: string | null
}): boolean {
  if (proxy.tags?.includes("auto_router")) return true
  if (isAutoRouterProxyName(proxy.name)) return true
  const declared = detectCountryFromName(proxy.name)
  if (proxy.subscriptionId && (!declared || declared === "EU")) {
    return true
  }
  return false
}

/**
 * Extracts an ISO-2 country code from regional-indicator flag emojis (e.g. 🇩🇪 -> DE)
 * or Russian/English country names in a proxy label.
 */
export function detectCountryFromName(name: string): string {
  if (!name) return ""
  // 1. Check Regional Indicator Flag Emoji pairs (U+1F1E6..U+1F1FF)
  const chars = Array.from(name)
  for (let i = 0; i < chars.length - 1; i++) {
    const c1 = chars[i].codePointAt(0) || 0
    const c2 = chars[i + 1].codePointAt(0) || 0
    if (c1 >= 0x1f1e6 && c1 <= 0x1f1ff && c2 >= 0x1f1e6 && c2 <= 0x1f1ff) {
      const code = String.fromCharCode(65 + (c1 - 0x1f1e6), 65 + (c2 - 0x1f1e6))
      if (code !== "EU") return code
    }
  }
  // 2. Keyword match (Russian + English)
  for (const [re, code] of COUNTRY_NAME_PATTERNS) {
    if (re.test(name)) return code
  }
  return ""
}

function decodeBase64Flexible(input: string): string {
  const cleaned = input.trim().replace(/-/g, "+").replace(/_/g, "/")
  const padded = cleaned + "=".repeat((4 - (cleaned.length % 4)) % 4)
  return Buffer.from(padded, "base64").toString("utf8")
}

function encodeBase64Url(input: string): string {
  return Buffer.from(input, "utf8").toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

const SUPPORTED_XRAY_PROXY_PROTOCOLS = new Set(["vless", "vmess", "trojan", "shadowsocks"])

function sanitizeXrayProxyOutbound(raw: unknown): Record<string, unknown> | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  const rec = raw as Record<string, unknown>
  const protocol = String(rec.protocol || "").toLowerCase()
  if (!SUPPORTED_XRAY_PROXY_PROTOCOLS.has(protocol)) return null
  const settings = rec.settings as Record<string, unknown> | undefined
  if (!settings || typeof settings !== "object") return null

  if (protocol === "vless" || protocol === "vmess") {
    const vnext = Array.isArray(settings.vnext) ? (settings.vnext[0] as Record<string, unknown> | undefined) : undefined
    if (!vnext || !String(vnext.address || "").trim() || !Number(vnext.port)) return null
  } else {
    const server = Array.isArray(settings.servers)
      ? (settings.servers[0] as Record<string, unknown> | undefined)
      : undefined
    if (!server || !String(server.address || "").trim() || !Number(server.port)) return null
  }

  const streamSettings = rec.streamSettings as Record<string, unknown> | undefined
  const sockopt = streamSettings?.sockopt as Record<string, unknown> | undefined
  // Skip dialerProxy chained outbounds that reference external tags not guaranteed to exist in isolated balancers
  if (sockopt && typeof sockopt.dialerProxy === "string" && sockopt.dialerProxy.trim()) {
    return null
  }

  const cloned = JSON.parse(JSON.stringify(rec)) as Record<string, unknown>
  delete cloned.tag
  // Xray 26+ removed `allowInsecure` and aborts startup if `allowInsecure: true` appears in tlsSettings
  const clonedStream = cloned.streamSettings as Record<string, unknown> | undefined
  if (clonedStream?.tlsSettings && typeof clonedStream.tlsSettings === "object") {
    delete (clonedStream.tlsSettings as Record<string, unknown>).allowInsecure
  }
  if (!cloned.mux || typeof cloned.mux !== "object") {
    cloned.mux = { enabled: false }
  }
  return cloned
}

function xrayOutboundSignature(ob: Record<string, unknown>): string {
  return JSON.stringify({
    protocol: ob.protocol,
    settings: ob.settings,
    streamSettings: ob.streamSettings,
  })
}

function xrayOutboundPriority(rawTag: unknown): number {
  const tag = String(rawTag || "").toLowerCase()
  if (tag === "fragment20") return 0
  if (tag === "proxy") return 1
  if (tag === "reserve-1") return 2
  if (tag === "reserve-2") return 3
  return 4
}

function extractDistinctXrayOutbounds(rawOutbounds: Array<Record<string, unknown>>, maxOutbounds = 6): Array<Record<string, unknown>> {
  const indexed = rawOutbounds
    .map((ob, idx) => ({ raw: ob, idx, sanitized: sanitizeXrayProxyOutbound(ob) }))
    .filter((entry): entry is { raw: Record<string, unknown>; idx: number; sanitized: Record<string, unknown> } =>
      Boolean(entry.sanitized)
    )
    .sort((a, b) => {
      const pa = xrayOutboundPriority(a.raw.tag)
      const pb = xrayOutboundPriority(b.raw.tag)
      return pa !== pb ? pa - pb : a.idx - b.idx
    })

  const seen = new Set<string>()
  const distinct: Array<Record<string, unknown>> = []
  for (const entry of indexed) {
    const sig = xrayOutboundSignature(entry.sanitized)
    if (seen.has(sig)) continue
    seen.add(sig)
    distinct.push(entry.sanitized)
    if (distinct.length >= maxOutbounds) break
  }
  return distinct
}

export function parseProxyUri(rawInput: string, fallbackName?: string): ParsedProxyUri {
  const rawUri = rawInput.trim()

  if (rawUri.startsWith("http://") || rawUri.startsWith("https://")) {
    const u = new URL(rawUri)
    const protocol: ProxyProtocol = rawUri.startsWith("https://") ? "https" : "http"
    const name =
      fallbackName ||
      decodeURIComponent(u.hash.slice(1)) ||
      `${protocol}-${u.hostname}:${u.port || (protocol === "https" ? 443 : 80)}`
    return {
      name,
      protocol,
      host: u.hostname,
      port: Number(u.port || (protocol === "https" ? 443 : 80)),
      country: detectCountryFromName(name),
      rawUri,
    }
  }

  if (
    rawUri.startsWith("socks5://") ||
    rawUri.startsWith("socks5h://") ||
    rawUri.startsWith("socks://")
  ) {
    // Preserve `socks5h://` so remote DNS resolution over SOCKS5 is never downgraded to local DNS
    const normalized = rawUri.startsWith("socks5h://")
      ? rawUri
      : rawUri.replace(/^socks:\/\//, "socks5://")
    const u = new URL(normalized)
    const name =
      fallbackName || decodeURIComponent(u.hash.slice(1)) || `socks5-${u.hostname}:${u.port || 1080}`
    return {
      name,
      protocol: "socks5",
      host: u.hostname,
      port: Number(u.port || 1080),
      country: detectCountryFromName(name),
      rawUri: normalized,
    }
  }

  if (rawUri.startsWith("vless://")) {
    const u = new URL(rawUri)
    const params = u.searchParams
    const host = u.hostname
    const port = Number(u.port || 443)
    const uuid = decodeURIComponent(u.username)
    const name = fallbackName || decodeURIComponent(u.hash.slice(1)) || `vless-${host}:${port}`
    const security = params.get("security") || "none"
    const transportType = params.get("type") || "tcp"

    const outbound: Record<string, unknown> = {
      type: "vless",
      server: host,
      server_port: port,
      uuid,
    }

    const flow = params.get("flow")
    if (flow) outbound.flow = flow

    if (security === "tls" || security === "reality") {
      const allowInsecure =
        params.get("allowInsecure") === "1" ||
        params.get("allowInsecure") === "true" ||
        params.get("insecure") === "1" ||
        params.get("insecure") === "true"
      const tls: Record<string, unknown> = {
        enabled: true,
        server_name: params.get("sni") || host,
        insecure: allowInsecure,
      }
      const fp = params.get("fp")
      if (fp) {
        tls.utls = { enabled: true, fingerprint: fp }
      } else if (security === "reality") {
        tls.utls = { enabled: true, fingerprint: "chrome" }
      }
      const alpn = params.get("alpn")
      if (alpn) tls.alpn = alpn.split(",").map((s) => s.trim()).filter(Boolean)
      if (security === "reality") {
        tls.reality = {
          enabled: true,
          public_key: params.get("pbk") || "",
          short_id: params.get("sid") || "",
        }
      }
      outbound.tls = tls
    }

    if (transportType === "ws") {
      outbound.transport = {
        type: "ws",
        path: params.get("path") || "/",
        headers: params.get("host") ? { Host: params.get("host") } : undefined,
      }
    } else if (transportType === "grpc") {
      outbound.transport = { type: "grpc", service_name: params.get("serviceName") || "" }
    } else if (transportType === "httpupgrade") {
      outbound.transport = {
        type: "httpupgrade",
        path: params.get("path") || "/",
        host: params.get("host") || undefined,
      }
    }

    // Build native Xray-core v26+ outbound (supports X25519MLKEM768 REALITY, VLESS ML-KEM encryption, XHTTP, gRPC, WS, Vision)
    const allowInsecureX =
      params.get("allowInsecure") === "1" ||
      params.get("allowInsecure") === "true" ||
      params.get("insecure") === "1" ||
      params.get("insecure") === "true"
    const fpX = params.get("fp") || "chrome"
    const alpnX = params.get("alpn")
      ? params.get("alpn")!.split(",").map((s) => s.trim()).filter(Boolean)
      : undefined
    const sniX = params.get("sni") || host
    const xrayNetwork =
      transportType === "tcp" || transportType === "raw"
        ? "raw"
        : transportType === "splithttp"
          ? "xhttp"
          : transportType
    const streamSettings: Record<string, unknown> = {
      network: xrayNetwork,
      security,
    }
    if (security === "reality") {
      streamSettings.realitySettings = {
        show: false,
        fingerprint: fpX,
        serverName: sniX,
        publicKey: params.get("pbk") || "",
        shortId: params.get("sid") || "",
        spiderX: params.get("spx") || "/",
      }
    } else if (security === "tls") {
      const pcsX = (
        params.get("pcs") ||
        params.get("pinnedPeerCertSha256") ||
        params.get("pinnedPeerCertificateChainSha256") ||
        ""
      ).trim()
      const vcnX = (params.get("vcn") || params.get("verifyPeerCertByName") || "").trim()
      const echX = (params.get("ech") || params.get("echConfigList") || "").trim()
      const esrParam = params.get("esr")
      const tlsSettingsX: Record<string, unknown> = {
        serverName: sniX,
        fingerprint: fpX,
        ...(alpnX && alpnX.length > 0 ? { alpn: alpnX } : {}),
        ...(pcsX ? { pinnedPeerCertSha256: pcsX } : {}),
        ...(vcnX ? { verifyPeerCertByName: vcnX } : {}),
        ...(echX ? { echConfigList: echX } : {}),
        ...(esrParam === "0" || esrParam === "false" ? { enableSessionResumption: false } : {}),
      }
      // Note: Xray 26+ removed `allowInsecure` (replaced by `pinnedPeerCertSha256` / `verifyPeerCertByName`)
      // and refuses to boot if `allowInsecure: true` is present in tlsSettings!
      void allowInsecureX
      streamSettings.tlsSettings = tlsSettingsX
    }
    if (xrayNetwork === "ws") {
      streamSettings.wsSettings = {
        path: params.get("path") || "/",
        ...(params.get("host") ? { host: params.get("host") } : {}),
      }
    } else if (xrayNetwork === "grpc") {
      streamSettings.grpcSettings = {
        serviceName: params.get("serviceName") || "",
        multiMode: params.get("mode") === "multi",
      }
    } else if (xrayNetwork === "httpupgrade") {
      streamSettings.httpupgradeSettings = {
        path: params.get("path") || "/",
        ...(params.get("host") ? { host: params.get("host") } : {}),
      }
    } else if (xrayNetwork === "xhttp") {
      streamSettings.xhttpSettings = {
        path: params.get("path") || "/",
        ...(params.get("host") ? { host: params.get("host") } : {}),
        ...(params.get("mode") ? { mode: params.get("mode") } : {}),
      }
    }
    const fmRaw = params.get("fm")
    if (fmRaw) {
      try {
        const fmParsed = JSON.parse(fmRaw) as Record<string, unknown>
        if (fmParsed && typeof fmParsed === "object" && !Array.isArray(fmParsed)) {
          streamSettings.finalmask = fmParsed
        }
      } catch {
        // ignore malformed finalmask JSON
      }
    }
    const xrayOutbound: Record<string, unknown> = {
      protocol: "vless",
      settings: {
        vnext: [
          {
            address: host,
            port,
            users: [
              {
                id: uuid,
                encryption: params.get("encryption") || "none",
                ...(flow ? { flow } : {}),
              },
            ],
          },
        ],
      },
      streamSettings,
      mux: { enabled: false },
    }

    let xrayOutbounds: Array<Record<string, unknown>> | undefined
    const xaltRaw = params.get("xalt")
    if (xaltRaw) {
      try {
        const decodedAlts = JSON.parse(decodeBase64Flexible(xaltRaw)) as unknown
        if (Array.isArray(decodedAlts) && decodedAlts.length > 0) {
          const seen = new Set<string>([xrayOutboundSignature(xrayOutbound)])
          const combined: Array<Record<string, unknown>> = [xrayOutbound]
          for (const item of decodedAlts) {
            const clean = sanitizeXrayProxyOutbound(item)
            if (!clean) continue
            const sig = xrayOutboundSignature(clean)
            if (seen.has(sig)) continue
            seen.add(sig)
            combined.push(clean)
            if (combined.length >= 6) break
          }
          if (combined.length > 1) {
            xrayOutbounds = combined
          }
        }
      } catch {
        // ignore malformed xalt alternates
      }
    }

    return {
      name,
      protocol: "vless",
      host,
      port,
      country: detectCountryFromName(name),
      rawUri,
      singboxOutbound: outbound,
      xrayOutbound,
      ...(xrayOutbounds ? { xrayOutbounds } : {}),
    }
  }

  if (rawUri.startsWith("vmess://")) {
    const json = JSON.parse(decodeBase64Flexible(rawUri.slice(8))) as Record<string, unknown>
    const host = String(json.add || "")
    const port = Number(json.port || 443)
    const name = fallbackName || String(json.ps || `vmess-${host}:${port}`)
    const outbound: Record<string, unknown> = {
      type: "vmess",
      server: host,
      server_port: port,
      uuid: String(json.id || ""),
      security: String(json.scy || "auto"),
      alter_id: Number(json.aid || 0),
    }
    if (json.tls === "tls") {
      outbound.tls = { enabled: true, server_name: String(json.sni || json.host || host) }
    }
    if (json.net === "ws") {
      outbound.transport = {
        type: "ws",
        path: String(json.path || "/"),
        headers: json.host ? { Host: String(json.host) } : undefined,
      }
    } else if (json.net === "grpc") {
      outbound.transport = { type: "grpc", service_name: String(json.path || "") }
    }
    return { name, protocol: "vmess", host, port, country: detectCountryFromName(name), rawUri, singboxOutbound: outbound }
  }

  if (rawUri.startsWith("ss://")) {
    const hashIdx = rawUri.indexOf("#")
    const fragment = hashIdx >= 0 ? decodeURIComponent(rawUri.slice(hashIdx + 1)) : ""
    const body = hashIdx >= 0 ? rawUri.slice(5, hashIdx) : rawUri.slice(5)

    let method = ""
    let password = ""
    let host = ""
    let port = 8388

    if (body.includes("@")) {
      const [userInfoRaw, serverPartRaw] = body.split("@")
      const serverPart = serverPartRaw.split("?")[0]
      const decodedUser = userInfoRaw.includes(":")
        ? decodeURIComponent(userInfoRaw)
        : decodeBase64Flexible(userInfoRaw)
      const colonIdx = decodedUser.indexOf(":")
      method = decodedUser.slice(0, colonIdx)
      password = decodedUser.slice(colonIdx + 1)
      const lastColon = serverPart.lastIndexOf(":")
      host = serverPart.slice(0, lastColon).replace(/^\[|\]$/g, "")
      port = Number(serverPart.slice(lastColon + 1))
    } else {
      const decoded = decodeBase64Flexible(body.split("?")[0])
      const atIdx = decoded.lastIndexOf("@")
      const userPart = decoded.slice(0, atIdx)
      const serverPart = decoded.slice(atIdx + 1)
      const colonIdx = userPart.indexOf(":")
      method = userPart.slice(0, colonIdx)
      password = userPart.slice(colonIdx + 1)
      const lastColon = serverPart.lastIndexOf(":")
      host = serverPart.slice(0, lastColon).replace(/^\[|\]$/g, "")
      port = Number(serverPart.slice(lastColon + 1))
    }

    const name = fallbackName || fragment || `ss-${host}:${port}`
    return {
      name,
      protocol: "shadowsocks",
      host,
      port,
      country: detectCountryFromName(name),
      rawUri,
      singboxOutbound: { type: "shadowsocks", server: host, server_port: port, method, password },
    }
  }

  if (rawUri.startsWith("trojan://")) {
    const u = new URL(rawUri)
    const params = u.searchParams
    const host = u.hostname
    const port = Number(u.port || 443)
    const name = fallbackName || decodeURIComponent(u.hash.slice(1)) || `trojan-${host}:${port}`
    const outbound: Record<string, unknown> = {
      type: "trojan",
      server: host,
      server_port: port,
      password: decodeURIComponent(u.username),
      tls: {
        enabled: true,
        server_name: params.get("sni") || host,
        insecure: params.get("allowInsecure") === "1",
      },
    }
    if (params.get("type") === "ws") {
      outbound.transport = {
        type: "ws",
        path: params.get("path") || "/",
        headers: params.get("host") ? { Host: params.get("host") } : undefined,
      }
    }
    return { name, protocol: "trojan", host, port, country: detectCountryFromName(name), rawUri, singboxOutbound: outbound }
  }

  if (rawUri.startsWith("hysteria2://") || rawUri.startsWith("hy2://")) {
    const normalized = rawUri.replace(/^hy2:\/\//, "hysteria2://")
    const u = new URL(normalized)
    const params = u.searchParams
    const host = u.hostname
    const port = Number(u.port || 443)
    const name = fallbackName || decodeURIComponent(u.hash.slice(1)) || `hy2-${host}:${port}`
    const outbound: Record<string, unknown> = {
      type: "hysteria2",
      server: host,
      server_port: port,
      password: decodeURIComponent(u.username),
      tls: {
        enabled: true,
        server_name: params.get("sni") || host,
        insecure: params.get("insecure") === "1",
      },
    }
    if (params.get("obfs") === "salamander" && params.get("obfs-password")) {
      outbound.obfs = { type: "salamander", password: params.get("obfs-password") }
    }
    return { name, protocol: "hysteria2", host, port, country: detectCountryFromName(name), rawUri: normalized, singboxOutbound: outbound }
  }

  throw new Error(`Unsupported proxy URI protocol: ${rawUri.slice(0, 24)}`)
}

export function parseSubscriptionPayload(rawBody: string): ParsedProxyUri[] {
  const trimmed = rawBody.trim()

  // Support native Xray / Happ JSON array subscription payloads: `[{ remarks, outbounds: [...] }, ...]`
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try {
      const jsonData = JSON.parse(trimmed) as unknown
      const configs = Array.isArray(jsonData) ? jsonData : [jsonData]
      const fromJson: ParsedProxyUri[] = []
      for (const item of configs) {
        if (!item || typeof item !== "object") continue
        const rec = item as Record<string, unknown>
        const remarks = String(rec.remarks || rec.ps || "").trim()
        const outbounds = Array.isArray(rec.outbounds) ? (rec.outbounds as Array<Record<string, unknown>>) : []
        // Preserve ALL distinct Happ/Xray proxy outbounds (proxy, reserve-1, reserve-2, fragment20, bounded-auto-*)
        // so Xray's native burstObservatory + leastPing balancer automatically fails over past ISP DPI blocks!
        const distinctOutbounds = extractDistinctXrayOutbounds(outbounds, 6)
        const vlessOb =
          distinctOutbounds.find((o) => o?.protocol === "vless") ||
          outbounds.find((o) => o?.protocol === "vless")
        if (!vlessOb) continue
        const vnext = ((vlessOb.settings as Record<string, unknown> | undefined)?.vnext as Array<Record<string, unknown>> | undefined)?.[0]
        const user = (vnext?.users as Array<Record<string, unknown>> | undefined)?.[0]
        const host = String(vnext?.address || "").trim()
        const port = Number(vnext?.port || 443)
        const uuid = String(user?.id || "").trim()
        if (!host || !uuid) continue
        const stream = (vlessOb.streamSettings as Record<string, unknown>) || {}
        const q = new URLSearchParams()
        const enc = String(user?.encryption || "none")
        q.set("encryption", enc)
        if (user?.flow) q.set("flow", String(user.flow))
        const netType = String(stream.network || "tcp")
        q.set("type", netType === "raw" ? "tcp" : netType)
        const sec = String(stream.security || "none")
        q.set("security", sec)
        if (sec === "reality" && stream.realitySettings && typeof stream.realitySettings === "object") {
          const rs = stream.realitySettings as Record<string, unknown>
          if (rs.serverName) q.set("sni", String(rs.serverName))
          if (rs.fingerprint) q.set("fp", String(rs.fingerprint))
          if (rs.publicKey) q.set("pbk", String(rs.publicKey))
          if (rs.shortId !== undefined) q.set("sid", String(rs.shortId))
          if (rs.spiderX) q.set("spx", String(rs.spiderX))
        } else if (sec === "tls" && stream.tlsSettings && typeof stream.tlsSettings === "object") {
          const ts = stream.tlsSettings as Record<string, unknown>
          if (ts.serverName) q.set("sni", String(ts.serverName))
          if (ts.fingerprint) q.set("fp", String(ts.fingerprint))
          if (ts.allowInsecure) q.set("allowInsecure", "1")
          if (Array.isArray(ts.alpn) && ts.alpn.length > 0) q.set("alpn", ts.alpn.join(","))
          const pcsVal =
            typeof ts.pinnedPeerCertSha256 === "string"
              ? ts.pinnedPeerCertSha256
              : Array.isArray(ts.pinnedPeerCertSha256)
                ? ts.pinnedPeerCertSha256.join(",")
                : typeof ts.pinnedPeerCertificateChainSha256 === "string"
                  ? ts.pinnedPeerCertificateChainSha256
                  : Array.isArray(ts.pinnedPeerCertificateChainSha256)
                    ? ts.pinnedPeerCertificateChainSha256.join(",")
                    : ""
          if (pcsVal.trim()) q.set("pcs", pcsVal.trim())
          const vcnVal =
            typeof ts.verifyPeerCertByName === "string"
              ? ts.verifyPeerCertByName
              : Array.isArray(ts.verifyPeerCertByName)
                ? ts.verifyPeerCertByName.join(",")
                : ""
          if (vcnVal.trim()) q.set("vcn", vcnVal.trim())
          if (typeof ts.echConfigList === "string" && ts.echConfigList.trim()) {
            q.set("ech", ts.echConfigList.trim())
          }
          if (ts.enableSessionResumption === false) {
            q.set("esr", "0")
          }
        }
        if (netType === "grpc" && stream.grpcSettings && typeof stream.grpcSettings === "object") {
          const gs = stream.grpcSettings as Record<string, unknown>
          if (gs.serviceName) q.set("serviceName", String(gs.serviceName))
          q.set("mode", gs.multiMode ? "multi" : "gun")
        } else if (netType === "ws" && stream.wsSettings && typeof stream.wsSettings === "object") {
          const ws = stream.wsSettings as Record<string, unknown>
          if (ws.path) q.set("path", String(ws.path))
          if (ws.host) q.set("host", String(ws.host))
        } else if (netType === "xhttp" && stream.xhttpSettings && typeof stream.xhttpSettings === "object") {
          const xs = stream.xhttpSettings as Record<string, unknown>
          if (xs.path) q.set("path", String(xs.path))
          if (xs.host) q.set("host", String(xs.host))
          if (xs.mode) q.set("mode", String(xs.mode))
        }
        if (stream.finalmask && typeof stream.finalmask === "object") {
          q.set("fm", JSON.stringify(stream.finalmask))
        }
        const primarySig = xrayOutboundSignature(vlessOb)
        const alternates = distinctOutbounds.filter((o) => xrayOutboundSignature(o) !== primarySig)
        if (alternates.length > 0) {
          q.set("xalt", encodeBase64Url(JSON.stringify(alternates)))
        }
        const label = remarks || `vless-${host}:${port}`
        const synthUri = `vless://${encodeURIComponent(uuid)}@${host}:${port}?${q.toString()}#${encodeURIComponent(label)}`
        try {
          fromJson.push(parseProxyUri(synthUri, label))
        } catch {
          // ignore invalid entry
        }
      }
      if (fromJson.length > 0) return fromJson
    } catch {
      // fall through to URI / base64 parsing
    }
  }

  let text = trimmed
  const uriPrefixes = [
    "vless://",
    "vmess://",
    "ss://",
    "trojan://",
    "hysteria2://",
    "hy2://",
    "http://",
    "https://",
    "socks5://",
  ]

  const hasDirectUris = uriPrefixes.some((p) => trimmed.includes(p))
  if (!hasDirectUris) {
    try {
      const decoded = decodeBase64Flexible(trimmed)
      if (uriPrefixes.some((p) => decoded.includes(p))) text = decoded
    } catch {
      // keep raw
    }
  }

  const parsed: ParsedProxyUri[] = []
  for (const line of text.split(/\r?\n/).map((l) => l.trim())) {
    if (!line || line.startsWith("#")) continue
    try {
      parsed.push(parseProxyUri(line))
    } catch {
      // skip invalid lines
    }
  }
  return parsed
}

export interface SingboxNodeBinding {
  proxyId: string
  name: string
  localPort: number
  outbound: Record<string, unknown>
  xrayOutbound?: Record<string, unknown>
  xrayOutbounds?: Array<Record<string, unknown>>
}

/**
 * Builds an Xray-core v26+ config with isolated per-node loopback inbounds.
 * Nodes imported from Happ/Xray multi-outbound subscriptions (`proxy`, `reserve-1`, `reserve-2`, `fragment20`)
 * automatically receive a per-node `leastPing` balancer backed by `burstObservatory` so DPI-blocked
 * primary IPs fail over transparently inside Xray just like the Happ client.
 */
export function buildXrayConfig(xrayNodes: SingboxNodeBinding[]): Record<string, unknown> {
  const inbounds: Array<Record<string, unknown>> = []
  const outbounds: Array<Record<string, unknown>> = []
  const rules: Array<Record<string, unknown>> = []
  const balancers: Array<Record<string, unknown>> = []

  for (const n of xrayNodes) {
    const inTag = `in_${n.proxyId}`
    inbounds.push({
      tag: inTag,
      listen: "127.0.0.1",
      port: n.localPort,
      protocol: "socks",
      settings: { auth: "noauth", udp: true },
    })

    const multiOuts =
      Array.isArray(n.xrayOutbounds) && n.xrayOutbounds.length > 1
        ? n.xrayOutbounds
        : n.xrayOutbound
          ? [n.xrayOutbound]
          : []

    if (multiOuts.length > 1) {
      const prefix = `mp_${n.proxyId}_`
      const balTag = `bal_${n.proxyId}`
      multiOuts.forEach((ob, idx) => {
        outbounds.push({
          ...ob,
          tag: `${prefix}${idx}`,
        })
      })
      balancers.push({
        tag: balTag,
        selector: [prefix],
        strategy: { type: "leastPing" },
        fallbackTag: `${prefix}0`,
      })
      rules.push({
        type: "field",
        inboundTag: [inTag],
        balancerTag: balTag,
      })
    } else if (multiOuts.length === 1) {
      const outTag = `out_${n.proxyId}`
      outbounds.push({
        ...multiOuts[0],
        tag: outTag,
      })
      rules.push({
        type: "field",
        inboundTag: [inTag],
        outboundTag: outTag,
      })
    }
  }

  outbounds.push({ tag: "direct", protocol: "freedom", settings: { domainStrategy: "UseIPv4" } })

  const cfg: Record<string, unknown> = {
    log: { loglevel: "warning" },
    inbounds,
    outbounds,
    routing: {
      domainStrategy: "AsIs",
      ...(balancers.length > 0 ? { balancers } : {}),
      rules,
    },
  }

  if (balancers.length > 0) {
    cfg.burstObservatory = {
      subjectSelector: ["mp_"],
      pingConfig: {
        destination: "https://www.gstatic.com/generate_204",
        connectivity: "https://www.gstatic.com/generate_204",
        interval: "300s",
        sampling: 1,
        timeout: "4s",
      },
    }
  }

  return cfg
}

export interface SingboxStatus {
  available: boolean
  binary: string
  version: string | null
  running: boolean
  pid: number | null
  activeNodes: Array<{ proxyId: string; name: string; localPort: number; core?: "xray" | "sing-box" }>
  lastReloadAt: string | null
  lastError: string | null
  recentLogs: string[]
}

export class SingboxManager {
  private proc: ChildProcess | null = null
  private xrayProc: ChildProcess | null = null
  private available = false
  private xrayAvailable = false
  private version: string | null = null
  private xrayVersion: string | null = null
  private activeNodes: Array<SingboxNodeBinding & { core: "xray" | "sing-box" }> = []
  private lastReloadAt: string | null = null
  private lastError: string | null = null
  private readonly logs: string[] = []
  private readonly configDir: string
  private readonly configPath: string
  private readonly xrayConfigPath: string

  constructor(private readonly env: EngineEnv) {
    this.configDir = resolve(env.dataDir, "singbox")
    this.configPath = resolve(this.configDir, "config.json")
    this.xrayConfigPath = resolve(this.configDir, "xray-config.json")
    mkdirSync(this.configDir, { recursive: true })
    this.detectBinary()
  }

  private pushLog(line: string): void {
    this.logs.push(`[${new Date().toISOString()}] ${line.trim()}`)
    if (this.logs.length > 200) this.logs.splice(0, this.logs.length - 200)
  }

  private detectBinary(): void {
    try {
      const out = execFileSync(this.env.singboxBin, ["version"], { encoding: "utf8", timeout: 3000 })
      this.available = true
      this.version = out.split(/\r?\n/)[0]?.trim() || "unknown"
    } catch {
      this.available = false
      this.version = null
    }
    try {
      const out = execFileSync(this.env.xrayBin, ["version"], { encoding: "utf8", timeout: 3000 })
      this.xrayAvailable = true
      this.xrayVersion = out.split(/\r?\n/)[0]?.trim() || "xray"
    } catch {
      this.xrayAvailable = false
      this.xrayVersion = null
    }
  }

  hasXray(): boolean {
    return this.xrayAvailable
  }

  getStatus(): SingboxStatus {
    const sbRunning = Boolean(this.proc && this.proc.exitCode === null)
    const xrRunning = Boolean(this.xrayProc && this.xrayProc.exitCode === null)
    const combinedVersion = [this.xrayVersion, this.version].filter(Boolean).join(" + ") || null
    return {
      available: this.available || this.xrayAvailable,
      binary: this.xrayAvailable ? `${this.env.xrayBin} + ${this.env.singboxBin}` : this.env.singboxBin,
      version: combinedVersion,
      running: sbRunning || xrRunning,
      pid: this.xrayProc?.pid ?? this.proc?.pid ?? null,
      activeNodes: this.activeNodes.map((n) => ({
        proxyId: n.proxyId,
        name: n.name,
        localPort: n.localPort,
        core: n.core,
      })),
      lastReloadAt: this.lastReloadAt,
      lastError: this.lastError,
      recentLogs: this.logs.slice(-80),
    }
  }

  async reload(nodes: SingboxNodeBinding[], dohServers: string[]): Promise<SingboxStatus> {
    await this.stopAndWait()
    this.lastReloadAt = new Date().toISOString()
    this.lastError = null
    void dohServers

    if (nodes.length === 0) {
      this.activeNodes = []
      this.pushLog("No tunnel nodes active; sidecars stopped.")
      return this.getStatus()
    }

    // Route VLESS (Xray v26 REALITY + ML-KEM + gRPC/WS/XHTTP + Happ multi-outbound balancers) through Xray-core when available,
    // and Hysteria2 / non-Xray protocols (or fallback) through sing-box!
    const xrayNodes = this.xrayAvailable
      ? nodes.filter((n) => Boolean(n.xrayOutbound || (n.xrayOutbounds && n.xrayOutbounds.length > 0)))
      : []
    const sbNodes = this.xrayAvailable
      ? nodes.filter((n) => !n.xrayOutbound && !(n.xrayOutbounds && n.xrayOutbounds.length > 0))
      : nodes
    this.activeNodes = [
      ...xrayNodes.map((n) => ({ ...n, core: "xray" as const })),
      ...sbNodes.map((n) => ({ ...n, core: "sing-box" as const })),
    ]

    if (xrayNodes.length > 0 && this.xrayAvailable) {
      const xrayConfig = buildXrayConfig(xrayNodes)
      writeFileSync(this.xrayConfigPath, JSON.stringify(xrayConfig, null, 2), { mode: 0o600 })
      try {
        const isLowRamHost = totalmem() < 3 * 1024 * 1024 * 1024
        const child = spawn(this.env.xrayBin, ["run", "-c", this.xrayConfigPath], {
          stdio: ["ignore", "pipe", "pipe"],
          env: {
            ...process.env,
            GOMEMLIMIT: process.env.XRAY_GOMEMLIMIT || (isLowRamHost ? "64MiB" : "128MiB"),
            GOGC: process.env.XRAY_GOGC || "100",
          },
        })
        this.xrayProc = child
        child.stdout?.on("data", (chunk: Buffer) => {
          for (const l of chunk.toString("utf8").split(/\r?\n/)) if (l.trim()) this.pushLog(`[xray] ${l}`)
        })
        child.stderr?.on("data", (chunk: Buffer) => {
          for (const l of chunk.toString("utf8").split(/\r?\n/)) if (l.trim()) this.pushLog(`[xray:err] ${l}`)
        })
        child.on("exit", (code, signal) => {
          this.pushLog(`xray exited (code=${code}, signal=${signal})`)
          if (this.xrayProc === child) this.xrayProc = null
        })
        child.on("error", (err) => {
          this.lastError = err.message
          this.pushLog(`xray error: ${err.message}`)
        })
        this.pushLog(`xray started with ${xrayNodes.length} isolated per-node loopback SOCKS5 inbounds`)
      } catch (err) {
        this.lastError = err instanceof Error ? err.message : String(err)
        this.pushLog(`Failed to spawn xray: ${this.lastError}`)
      }
    }

    if (sbNodes.length > 0) {
      const inbounds = sbNodes.map((n) => ({
        type: "mixed",
        tag: `in_${n.proxyId}`,
        listen: "127.0.0.1",
        listen_port: n.localPort,
      }))
      const outbounds: Array<Record<string, unknown>> = [
        ...sbNodes.map((n) => ({ ...n.outbound, tag: `out_${n.proxyId}` })),
        { type: "direct", tag: "direct" },
      ]
      const rules = sbNodes.map((n) => ({ inbound: [`in_${n.proxyId}`], outbound: `out_${n.proxyId}` }))

      const isLegacy11 = Boolean(this.version && /\b1\.(?:9|10|11)\./.test(this.version))
      const dnsBlock = isLegacy11
        ? {
            servers: [{ tag: "local", address: "local", detour: "direct" }],
            final: "local",
            strategy: "ipv4_only",
          }
        : {
            servers: [{ tag: "local", type: "local" }],
            final: "local",
            strategy: "ipv4_only",
          }

      const config = {
        log: { level: "warn", timestamp: false },
        dns: dnsBlock,
        inbounds,
        outbounds,
        route: { rules, final: "direct", default_domain_resolver: isLegacy11 ? undefined : "local" },
      }

      writeFileSync(this.configPath, JSON.stringify(config, null, 2), { mode: 0o600 })

      if (!this.available) {
        this.lastError = `sing-box binary '${this.env.singboxBin}' not found locally`
        this.pushLog(this.lastError)
        return this.getStatus()
      }

      try {
        const isLowRamHost = totalmem() < 3 * 1024 * 1024 * 1024
        const child = spawn(this.env.singboxBin, ["run", "-c", this.configPath], {
          stdio: ["ignore", "pipe", "pipe"],
          env: {
            ...process.env,
            GOMEMLIMIT: process.env.SINGBOX_GOMEMLIMIT || (isLowRamHost ? "48MiB" : "96MiB"),
            GOGC: process.env.SINGBOX_GOGC || "100",
          },
        })
        this.proc = child
        child.stdout?.on("data", (chunk: Buffer) => {
          for (const l of chunk.toString("utf8").split(/\r?\n/)) if (l.trim()) this.pushLog(`[sb] ${l}`)
        })
        child.stderr?.on("data", (chunk: Buffer) => {
          for (const l of chunk.toString("utf8").split(/\r?\n/)) if (l.trim()) this.pushLog(`[sb:err] ${l}`)
        })
        child.on("exit", (code, signal) => {
          this.pushLog(`sing-box exited (code=${code}, signal=${signal})`)
          if (this.proc === child) this.proc = null
        })
        child.on("error", (err) => {
          this.lastError = err.message
          this.pushLog(`sing-box error: ${err.message}`)
        })
        this.pushLog(`sing-box started with ${sbNodes.length} isolated per-node loopback inbounds`)
      } catch (err) {
        this.lastError = err instanceof Error ? err.message : String(err)
        this.pushLog(`Failed to spawn sing-box: ${this.lastError}`)
      }
    }

    // Wait until sidecar loopback ports are actually listening so immediate health probes never race ECONNREFUSED
    const readyChecks: Promise<void>[] = []
    if (xrayNodes.length > 0 && this.xrayProc && this.xrayProc.exitCode === null) {
      readyChecks.push(this.waitLocalPortReady(xrayNodes[xrayNodes.length - 1].localPort, this.xrayProc, 2500))
    }
    if (sbNodes.length > 0 && this.proc && this.proc.exitCode === null) {
      readyChecks.push(this.waitLocalPortReady(sbNodes[sbNodes.length - 1].localPort, this.proc, 2500))
    }
    if (readyChecks.length > 0) {
      await Promise.all(readyChecks)
    }

    return this.getStatus()
  }

  private async waitLocalPortReady(
    port: number,
    child: ChildProcess,
    timeoutMs = 2500
  ): Promise<void> {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (child.exitCode !== null) return
      const ok = await new Promise<boolean>((res) => {
        const sock = createConnection({ host: "127.0.0.1", port })
        let settled = false
        const finish = (v: boolean) => {
          if (settled) return
          settled = true
          try {
            sock.destroy()
          } catch {
            // ignore
          }
          res(v)
        }
        sock.once("connect", () => finish(true))
        sock.once("error", () => finish(false))
        sock.setTimeout(150, () => finish(false))
      })
      if (ok) return
      await new Promise((r) => setTimeout(r, 60))
    }
  }

  private async waitChildExit(child: ChildProcess | null, timeoutMs = 1500): Promise<void> {
    if (!child || child.exitCode !== null) return
    await new Promise<void>((resolveWait) => {
      let settled = false
      const done = () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolveWait()
      }
      child.once("exit", done)
      const timer = setTimeout(() => {
        try {
          if (child.exitCode === null) child.kill("SIGKILL")
        } catch {
          // ignore
        }
        setTimeout(done, 120)
      }, timeoutMs)
    })
  }

  async stopAndWait(): Promise<void> {
    const prevXray = this.xrayProc
    const prevSb = this.proc
    this.stop()
    await Promise.all([this.waitChildExit(prevXray), this.waitChildExit(prevSb)])
  }

  stop(): void {
    if (this.xrayProc && this.xrayProc.exitCode === null) {
      try {
        this.xrayProc.kill("SIGTERM")
      } catch {
        // ignore
      }
    }
    this.xrayProc = null
    if (this.proc && this.proc.exitCode === null) {
      try {
        this.proc.kill("SIGTERM")
      } catch {
        // ignore
      }
    }
    this.proc = null
  }
}
