// Re-export from open-sse with localDb integration
import { getModelAliases, getComboByName, getProviderNodes } from "@/lib/localDb";
import { parseModel as parseModelCore, resolveModelAliasFromMap, getModelInfoCore } from "open-sse/services/model.js";
import { ttlCache /* P2 cache */ } from "@/lib/cache/ttlCache.js";

// Local provider alias overrides (HMR-friendly, applied on top of open-sse map)
const LOCAL_PROVIDER_ALIASES = {
  xmtp: "xiaomi-tokenplan",
  "xiaomi-tokenplan": "xiaomi-tokenplan",
};

export function parseModel(modelStr) {
  const parsed = parseModelCore(modelStr);
  if (parsed?.providerAlias && LOCAL_PROVIDER_ALIASES[parsed.providerAlias]) {
    return { ...parsed, provider: LOCAL_PROVIDER_ALIASES[parsed.providerAlias] };
  }
  return parsed;
}

/**
 * Resolve model alias from localDb (cached for performance).
 */
export async function resolveModelAlias(alias) {
  const aliases = await getModelAliases();
  return resolveModelAliasFromMap(alias, aliases);
}

// ── P2: Get all provider nodes in one query + memory cache ──────────────
async function loadAllProviderNodes() {
  const raw = await getProviderNodes();
  // Classify into type buckets
  const nodes = {
    openai: [],
    anthropic: [],
    embedding: [],
  };
  for (const node of raw) {
    if (node.type === "openai-compatible") nodes.openai.push(node);
    else if (node.type === "anthropic-compatible") nodes.anthropic.push(node);
    else if (node.type === "custom-embedding") nodes.embedding.push(node);
  }
  return nodes;
}

function cachedProviderNodes() {
  return ttlCache("provider-nodes:all", loadAllProviderNodes, 30_000);
}

/**
 * Get full model info (parse or resolve)
 * P2 optimized: 1 query instead of 3 for provider nodes
 */
export async function getModelInfo(modelStr) {
  const parsed = parseModel(modelStr);

  if (!parsed.isAlias) {
    // P2: single query for all node types + cache
    const nodes = await cachedProviderNodes();

    const matchedOpenAI = nodes.openai.find((node) => node.prefix === parsed.providerAlias);
    if (matchedOpenAI) {
      return { provider: matchedOpenAI.id, model: parsed.model };
    }

    const matchedAnthropic = nodes.anthropic.find((node) => node.prefix === parsed.providerAlias);
    if (matchedAnthropic) {
      return { provider: matchedAnthropic.id, model: parsed.model };
    }

    const matchedEmbedding = nodes.embedding.find((node) => node.prefix === parsed.providerAlias);
    if (matchedEmbedding) {
      return { provider: matchedEmbedding.id, model: parsed.model };
    }
    return {
      provider: parsed.provider,
      model: parsed.model
    };
  }

  // Check if this is a combo name before resolving as alias
  const combo = await getComboByName(parsed.model);
  if (combo) {
    return { provider: null, model: parsed.model };
  }

  return getModelInfoCore(modelStr, getModelAliases);
}

/**
 * Check if model is a combo and get models list
 * @returns {Promise<string[]|null>} Array of models or null if not a combo
 */
export async function getComboModels(modelStr) {
  if (modelStr.includes("/")) return null;
  const combo = await getComboByName(modelStr);
  if (combo && combo.models && combo.models.length > 0) {
    return combo.models;
  }
  return null;
}
