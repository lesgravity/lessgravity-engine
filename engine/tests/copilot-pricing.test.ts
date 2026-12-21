import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { estimateCostUsd } from "../src/providers/catalog.js"
import { parseCopilotUserQuota } from "../src/providers/copilot-quota.js"
import { pricingRegistry, resolveEffectiveContextWindow } from "../src/providers/pricing.js"

describe("GitHub Copilot quota parser (0/200 inversion regression suite)", () => {
  it("reports 0/200 exhausted when remaining=0 and percent_remaining=0", () => {
    const parsed = parseCopilotUserQuota({
      copilot_plan: "individual",
      quota_reset_date_utc: "2026-05-01T00:00:00Z",
      quota_snapshots: {
        premium_interactions: {
          entitlement: 200,
          remaining: 0,
          percent_remaining: 0,
          unlimited: false,
        },
        chat: { unlimited: true, entitlement: 0, remaining: 0 },
      },
    })
    assert.equal(parsed.subscriptionName, "Copilot Pro")
    assert.equal(parsed.creditsExhausted, true)
    assert.equal(parsed.credits?.remaining, 0)
    assert.equal(parsed.credits?.used, 200)
    assert.equal(parsed.credits?.limit, 200)
    assert.equal(parsed.overallRemainingPct, 0)
  })

  it("NEVER inverts 0/200 to 200/200 when remaining field is omitted and percent_remaining=0 or used=200", () => {
    const byPct = parseCopilotUserQuota({
      copilot_plan: "individual",
      quota_snapshots: {
        premium_interactions: {
          entitlement: 200,
          percent_remaining: 0,
          unlimited: false,
        },
      },
    })
    assert.equal(byPct.creditsExhausted, true)
    assert.equal(byPct.credits?.remaining, 0)
    assert.equal(byPct.credits?.used, 200)
    assert.equal(byPct.overallRemainingPct, 0)

    const byUsed = parseCopilotUserQuota({
      copilot_plan: "pro_plus",
      quota_snapshots: {
        ai_credits: {
          entitlement: 200,
          used: 200,
          unlimited: false,
        },
      },
    })
    assert.equal(byUsed.creditsExhausted, true)
    assert.equal(byUsed.credits?.remaining, 0)
    assert.equal(byUsed.credits?.used, 200)
    assert.equal(byUsed.overallRemainingPct, 0)
  })

  it("NEVER inflates included remaining credits with overage_entitlement", () => {
    const parsed = parseCopilotUserQuota({
      copilot_plan: "individual",
      quota_snapshots: {
        premium_interactions: {
          entitlement: 200,
          remaining: -4,
          overage_count: 4,
          overage_entitlement: 500,
          overage_permitted: true,
          percent_remaining: 0,
          unlimited: false,
        },
      },
    })
    assert.equal(parsed.creditsExhausted, true)
    assert.equal(parsed.credits?.remaining, 0)
    assert.equal(parsed.credits?.limit, 200)
    assert.equal(parsed.overallRemainingPct, 0)
  })

  it("parses monthly_quotas + limited_user_quotas fallback accurately when 0 remaining", () => {
    const parsed = parseCopilotUserQuota({
      copilot_plan: "free",
      limited_user_reset_date: "2026-05-01T00:00:00Z",
      monthly_quotas: { chat: 200, completions: 2000 },
      limited_user_quotas: { chat: 0, completions: 1500 },
    })
    assert.equal(parsed.creditsExhausted, true)
    assert.equal(parsed.credits?.remaining, 0)
    assert.equal(parsed.credits?.used, 200)
    assert.equal(parsed.credits?.limit, 200)
    assert.equal(parsed.overallRemainingPct, 0)
  })

  it("reports partial remaining quota accurately (140/200 = 70%)", () => {
    const parsed = parseCopilotUserQuota({
      copilot_plan: "individual",
      quota_snapshots: {
        premium_interactions: {
          entitlement: 200,
          remaining: 140,
          percent_remaining: 70,
          unlimited: false,
        },
      },
    })
    assert.equal(parsed.creditsExhausted, false)
    assert.equal(parsed.credits?.remaining, 140)
    assert.equal(parsed.credits?.used, 60)
    assert.equal(parsed.overallRemainingPct, 70)
  })
})

describe("API-first multi-currency pricing engine", () => {
  it("calculates API-equivalent cost for subscription accounts and all models regardless of source", () => {
    const res = pricingRegistry.resolveRequestCost({
      modelId: "claude-sonnet-5-5",
      provider: "claude",
      authType: "oauth",
      usage: { inputTokens: 1_000_000, outputTokens: 200_000, cachedTokens: 0 },
    })
    assert.ok(res.costUsd > 0, `Expected positive API-equivalent cost for subscription model, got ${res.costUsd}`)
    assert.ok(res.costNative > 0)
    const agRes = pricingRegistry.resolveRequestCost({
      modelId: "gemini-4-neon-xhigh",
      provider: "antigravity",
      authType: "oauth",
      usage: { inputTokens: 100_000, outputTokens: 10_000, cachedTokens: 50_000 },
    })
    assert.ok(agRes.costUsd > 0, `Expected positive cost for Antigravity subscription model, got ${agRes.costUsd}`)
  })

  it("uses exact upstream API reportedCostUsd when present (Tier 1)", () => {
    pricingRegistry.setFxRatesForTest({ CNY: 7.2, RUB: 90 })
    const res = pricingRegistry.resolveRequestCost({
      modelId: "deepseek/deepseek-chat",
      provider: "openrouter",
      authType: "api_key",
      usage: {
        inputTokens: 50_000,
        outputTokens: 5_000,
        cachedTokens: 0,
        reportedCostUsd: 0.012345,
      },
      accountCurrency: "USD",
    })
    assert.equal(res.costSource, "api_response")
    assert.equal(res.costUsd, 0.012345)
    assert.equal(res.costNative, 0.012345)
  })

  it("converts DeepSeek CNY spend accurately using live FX rates instead of treating ¥5 as $5", () => {
    pricingRegistry.setFxRatesForTest({ CNY: 7.25, RUB: 90 })
    // 1M cached input + 1M uncached input + 1M output on deepseek-chat (CNY billing account)
    const res = pricingRegistry.resolveRequestCost({
      modelId: "deepseek-chat",
      provider: "deepseek",
      authType: "api_key",
      usage: {
        inputTokens: 2_000_000,
        cachedTokens: 1_000_000,
        outputTokens: 1_000_000,
      },
      accountCurrency: "CNY",
    })
    assert.equal(res.costCurrency, "CNY")
    assert.ok(res.costUsd > 0)
    // Native CNY must be ~7.25x the USD cost, NEVER equal to USD!
    const ratio = res.costNative / res.costUsd
    assert.ok(Math.abs(ratio - 7.25) < 0.05, `Expected CNY/USD ratio ~7.25, got ${ratio}`)
    // Verify 5 CNY converts to ~$0.69 (NOT $5.00!)
    const fiveCnyInUsd = pricingRegistry.convertCurrency(5, "CNY", "USD")
    assert.ok(fiveCnyInUsd > 0.6 && fiveCnyInUsd < 0.8, `Expected 5 CNY ≈ $0.69, got $${fiveCnyInUsd}`)
    // Verify 5 CNY in RUB is ~62 RUB (NOT ~450 RUB!)
    const fiveCnyInRub = pricingRegistry.convertCurrency(5, "CNY", "RUB")
    assert.ok(fiveCnyInRub > 55 && fiveCnyInRub < 70, `Expected 5 CNY ≈ 62 RUB, got ${fiveCnyInRub} RUB`)
  })

  it("prefers per-account /models API pricing over static fallback and updates context window via live catalog", async () => {
    pricingRegistry.registerAccountModelPrice("custom_openai", "my-custom-coder-v2", {
      inputPer1M: 1.5,
      outputPer1M: 6.0,
      cacheReadPer1M: 0.15,
      contextWindow: 256_000,
    })

    const res = pricingRegistry.resolveRequestCost({
      modelId: "my-custom-coder-v2",
      provider: "custom_openai",
      authType: "api_key",
      usage: {
        inputTokens: 1_000_000,
        cachedTokens: 500_000,
        outputTokens: 500_000,
      },
    })
    assert.equal(res.costSource, "api_catalog")
    // 0.5M uncached * 1.5 + 0.5M cached * 0.15 + 0.5M output * 6.0 = 0.75 + 0.075 + 3.0 = 3.825
    assert.ok(Math.abs(res.costUsd - 3.825) < 0.001, `Expected $3.825, got $${res.costUsd}`)
    assert.equal(resolveEffectiveContextWindow("my-custom-coder-v2", "custom_openai"), 256_000)

    // Mock OpenRouter public catalog fetch
    const mockFetch = (async () =>
      new Response(
        JSON.stringify({
          data: [
            {
              id: "acme/ultra-reasoner-x",
              context_length: 512_000,
              pricing: {
                prompt: "0.000002",
                completion: "0.000008",
                input_cache_read: "0.0000004",
              },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )) as unknown as typeof fetch

    const added = await pricingRegistry.refreshOpenRouterCatalog(mockFetch)
    assert.ok(added >= 1)
    assert.equal(resolveEffectiveContextWindow("acme/ultra-reasoner-x"), 512_000)
    const catCost = pricingRegistry.resolveRequestCost({
      modelId: "ultra-reasoner-x",
      provider: "openrouter",
      authType: "api_key",
      usage: {
        inputTokens: 1_000_000,
        cachedTokens: 0,
        outputTokens: 1_000_000,
      },
    })
    assert.equal(catCost.costSource, "api_catalog")
    assert.ok(Math.abs(catCost.costUsd - 10) < 0.001, `Expected $10, got $${catCost.costUsd}`)
  })

  it("preserves provider-specific cachedRatio in estimateCostUsd even when model exists in static catalog", () => {
    // deepseek-chat is in MODEL_CATALOG (input $0.27/1M) with cachedRatio 0.1 (NOT default 0.25!)
    const dsChatCached = estimateCostUsd("deepseek-chat", "deepseek", 1_000_000, 0, 1_000_000)
    assert.ok(
      Math.abs(dsChatCached - 0.027) < 0.001,
      `Expected 1M cached deepseek-chat input ≈ $0.027 (0.1x), got $${dsChatCached}`
    )

    // deepseek-flash has cachedRatio 0.02 (2% of $0.30/1M = $0.006/1M cached)
    const dsFlashCached = estimateCostUsd("deepseek-flash", "deepseek", 1_000_000, 0, 1_000_000)
    assert.ok(
      Math.abs(dsFlashCached - 0.006) < 0.0005,
      `Expected 1M cached deepseek-flash input ≈ $0.006 (0.02x), got $${dsFlashCached}`
    )

    // claude-sonnet-4-6 has cachedRatio 0.1 (10% of $3.00/1M = $0.30/1M cached)
    const claudeCached = estimateCostUsd("claude-sonnet-4-6", "anthropic", 1_000_000, 0, 1_000_000)
    assert.ok(
      Math.abs(claudeCached - 0.3) < 0.005,
      `Expected 1M cached claude-sonnet-4-6 input ≈ $0.30 (0.1x), got $${claudeCached}`
    )
  })
})
