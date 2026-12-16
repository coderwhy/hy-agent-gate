import type { ProviderDefinition } from "./types.js";

export const BUILTIN_PROVIDERS: Record<string, ProviderDefinition> = {
  openai: {
    id: "openai",
    name: "OpenAI",
    category: "llm",
    defaultBaseUrl: "https://api.openai.com/v1",
    authMode: "bearer",
    pricing: { inputPer1M: 2.5, outputPer1M: 10.0 },
  },
  anthropic: {
    id: "anthropic",
    name: "Anthropic (Claude)",
    category: "llm",
    defaultBaseUrl: "https://api.anthropic.com",
    authMode: "x-api-key",
    authHeaderName: "x-api-key",
    extraHeaders: { "anthropic-version": "2023-06-01" },
    pricing: { inputPer1M: 3.0, outputPer1M: 15.0 },
  },
  gemini: {
    id: "gemini",
    name: "Google Gemini",
    category: "llm",
    defaultBaseUrl: "https://generativelanguage.googleapis.com",
    authMode: "google-api-key",
    authHeaderName: "x-goog-api-key",
    pricing: { inputPer1M: 1.25, outputPer1M: 10.0 },
  },
  deepseek: {
    id: "deepseek",
    name: "DeepSeek",
    category: "llm",
    defaultBaseUrl: "https://api.deepseek.com",
    authMode: "bearer",
    domestic: true,
    pricing: { inputPer1M: 0.27, outputPer1M: 1.1 },
  },
  dashscope: {
    id: "dashscope",
    name: "Alibaba DashScope (Qwen)",
    category: "llm",
    defaultBaseUrl: "https://dashscope.aliyuncs.com/compatible-mode/v1",
    authMode: "bearer",
    domestic: true,
    pricing: { inputPer1M: 0.4, outputPer1M: 1.2 },
  },
  ark: {
    id: "ark",
    name: "Volcengine Ark (Doubao)",
    category: "llm",
    defaultBaseUrl: "https://ark.cn-beijing.volces.com/api/v3",
    authMode: "bearer",
    domestic: true,
    pricing: { inputPer1M: 0.4, outputPer1M: 1.2 },
  },
  moonshot: {
    id: "moonshot",
    name: "Moonshot (Kimi)",
    category: "llm",
    defaultBaseUrl: "https://api.moonshot.cn/v1",
    authMode: "bearer",
    domestic: true,
    pricing: { inputPer1M: 0.6, outputPer1M: 2.5 },
  },
  zhipu: {
    id: "zhipu",
    name: "Zhipu AI (GLM)",
    category: "llm",
    defaultBaseUrl: "https://open.bigmodel.cn/api/paas/v4",
    authMode: "bearer",
    domestic: true,
    pricing: { inputPer1M: 0.5, outputPer1M: 2.0 },
  },
  openrouter: {
    id: "openrouter",
    name: "OpenRouter",
    category: "llm",
    defaultBaseUrl: "https://openrouter.ai/api/v1",
    authMode: "bearer",
    pricing: { inputPer1M: 2.5, outputPer1M: 10.0 },
  },
  cloudflare: {
    id: "cloudflare",
    name: "Cloudflare API",
    category: "cloud",
    defaultBaseUrl: "https://api.cloudflare.com/client/v4",
    authMode: "bearer",
  },
  github: {
    id: "github",
    name: "GitHub API",
    category: "git",
    defaultBaseUrl: "https://api.github.com",
    authMode: "bearer",
    extraHeaders: {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
  },
};

export function getProviderDefinition(providerId: string): ProviderDefinition {
  const builtin = BUILTIN_PROVIDERS[providerId.toLowerCase()];
  if (builtin) return builtin;
  return {
    id: providerId.toLowerCase(),
    name: providerId,
    category: "custom",
    defaultBaseUrl: "",
    authMode: "bearer",
  };
}

export interface TokenUsage {
  inputTokens: number;
  outputTokens: number;
}

/**
 * Best-effort token usage extraction from JSON or SSE payloads across
 * OpenAI-compatible, Anthropic, and Gemini responses.
 */
export function extractTokenUsageFromText(bodyText: string): TokenUsage | null {
  if (!bodyText) return null;
  let inputTokens = 0;
  let outputTokens = 0;

  // Match OpenAI / DeepSeek / Qwen / OpenRouter JSON or SSE usage blocks
  const promptMatches = [...bodyText.matchAll(/"prompt_tokens"\s*:\s*(\d+)/g)];
  const completionMatches = [...bodyText.matchAll(/"completion_tokens"\s*:\s*(\d+)/g)];
  if (promptMatches.length > 0 || completionMatches.length > 0) {
    inputTokens = Number(promptMatches.at(-1)?.[1] ?? 0);
    outputTokens = Number(completionMatches.at(-1)?.[1] ?? 0);
    return { inputTokens, outputTokens };
  }

  // Match Anthropic usage blocks (message_start + message_delta)
  const inMatches = [...bodyText.matchAll(/"input_tokens"\s*:\s*(\d+)/g)];
  const outMatches = [...bodyText.matchAll(/"output_tokens"\s*:\s*(\d+)/g)];
  if (inMatches.length > 0 || outMatches.length > 0) {
    inputTokens = Number(inMatches.at(-1)?.[1] ?? 0);
    outputTokens = Number(outMatches.at(-1)?.[1] ?? 0);
    return { inputTokens, outputTokens };
  }

  // Match Gemini usageMetadata
  const gemIn = [...bodyText.matchAll(/"promptTokenCount"\s*:\s*(\d+)/g)];
  const gemOut = [...bodyText.matchAll(/"candidatesTokenCount"\s*:\s*(\d+)/g)];
  if (gemIn.length > 0 || gemOut.length > 0) {
    inputTokens = Number(gemIn.at(-1)?.[1] ?? 0);
    outputTokens = Number(gemOut.at(-1)?.[1] ?? 0);
    return { inputTokens, outputTokens };
  }

  return null;
}

export function estimateUsageCostUsd(providerId: string, usage: TokenUsage | null): number {
  const def = getProviderDefinition(providerId);
  if (!def.pricing) return 0;
  if (!usage) {
    // Minimal floor when upstream omits usage so runaway loops still consume budget
    return 0.001;
  }
  const inputCost = (usage.inputTokens / 1_000_000) * def.pricing.inputPer1M;
  const outputCost = (usage.outputTokens / 1_000_000) * def.pricing.outputPer1M;
  return Number((inputCost + outputCost).toFixed(6));
}
