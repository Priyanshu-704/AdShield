/**
 * AdShield Filter Manager
 * Manages settings, filter lists, custom rule parsing/caching,
 * and Chrome Declarative Net Request (DNR) static/dynamic/session rules.
 */

export const STORAGE_KEYS = {
  SETTINGS: 'adshield_settings',
  STATS: 'adshield_stats',
  FILTER_CACHE: 'adshield_filter_cache'
};

export const STATIC_RULESET_ID = 'ruleset_main';

export const RULE_ID_RANGES = {
  BANNERS: { min: 1000, max: 1999, settingKey: 'blockBanners', category: 'banner' },
  TRACKERS: { min: 2000, max: 2999, settingKey: 'blockTrackers', category: 'tracker' },
  VIDEO: { min: 3000, max: 3999, settingKey: 'blockVideoAds', category: 'video' },
  POPUPS: { min: 4000, max: 4999, settingKey: 'blockPopups', category: 'popup' },
  WHITELIST: { min: 10000, max: 19999 },
  CUSTOM: { min: 20000, max: 29999 },
  PAUSED_SESSION: { min: 30000, max: 39999 }
};

export const DEFAULT_SETTINGS = {
  globalEnabled: true,
  blockTrackers: true,
  blockPopups: true,
  blockRedirects: true,
  blockVideoAds: true,
  blockBanners: true,
  blockSponsored: true,
  whitelist: [],
  pausedSites: {},
  customRules: [],
  filterLists: {
    easylist: {
      name: 'EasyList (Banners & Display)',
      enabled: true,
      ruleCount: 50,
      lastUpdated: null
    },
    easyprivacy: {
      name: 'EasyPrivacy (Trackers & Analytics)',
      enabled: true,
      ruleCount: 40,
      lastUpdated: null
    },
    youtube: {
      name: 'AdShield YouTube & Video Filters',
      enabled: true,
      ruleCount: 20,
      lastUpdated: null
    },
    popups: {
      name: 'AdShield Pop-up & Redirect List',
      enabled: true,
      ruleCount: 38,
      lastUpdated: null
    }
  }
};

export function getDateKeys(date = new Date()) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  const todayDate = `${year}-${month}-${day}`;

  // ISO week calculation
  const temp = new Date(Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()));
  const dayNum = temp.getUTCDay() || 7;
  temp.setUTCDate(temp.getUTCDate() + 4 - dayNum);
  const yearStart = new Date(Date.UTC(temp.getUTCFullYear(), 0, 1));
  const weekNo = Math.ceil((((temp - yearStart) / 86400000) + 1) / 7);
  const weekKey = `${temp.getUTCFullYear()}-W${String(weekNo).padStart(2, '0')}`;

  return { todayDate, weekKey };
}

export function createDefaultStats() {
  const { todayDate, weekKey } = getDateKeys();
  return {
    totalBlocked: 0,
    todayBlocked: 0,
    todayDate,
    weekBlocked: 0,
    weekKey,
    dailyHistory: { [todayDate]: 0 },
    sitesProtected: {},
    categoryCounts: {
      video: 0,
      banner: 0,
      tracker: 0,
      popup: 0,
      sponsored: 0
    }
  };
}

/**
 * Normalizes a URL or domain string into a clean lowercase hostname without leading "www.".
 */
export function normalizeDomain(input) {
  if (!input || typeof input !== 'string') return '';
  let value = input.trim().toLowerCase();
  if (!value) return '';

  try {
    if (value.includes('://')) {
      value = new URL(value).hostname;
    } else {
      value = value.split('/')[0].split('?')[0].split('#')[0].split(':')[0];
    }
  } catch {
    return '';
  }

  value = value.replace(/^\.+|\.+$/g, '');
  if (value.startsWith('www.')) {
    value = value.slice(4);
  }
  // Basic domain validation
  if (!value || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(value)) {
    // Allow localhost or single-label hostnames for local testing
    if (value !== 'localhost') return '';
  }
  return value;
}

/**
 * Checks whether a hostname matches any domain in a list (exact or subdomain).
 */
export function isDomainMatched(hostname, domains) {
  const host = normalizeDomain(hostname);
  if (!host || !Array.isArray(domains) || domains.length === 0) return false;
  return domains.some((entry) => {
    const target = normalizeDomain(entry);
    if (!target) return false;
    return host === target || host.endsWith(`.${target}`);
  });
}

/**
 * Maps a DNR rule ID to a statistics category.
 */
export function getCategoryFromRuleId(ruleId) {
  if (ruleId >= RULE_ID_RANGES.TRACKERS.min && ruleId <= RULE_ID_RANGES.TRACKERS.max) {
    return 'tracker';
  }
  if (ruleId >= RULE_ID_RANGES.VIDEO.min && ruleId <= RULE_ID_RANGES.VIDEO.max) {
    return 'video';
  }
  if (ruleId >= RULE_ID_RANGES.POPUPS.min && ruleId <= RULE_ID_RANGES.POPUPS.max) {
    return 'popup';
  }
  return 'banner';
}

const RESOURCE_TYPE_MAP = {
  script: 'script',
  image: 'image',
  stylesheet: 'stylesheet',
  css: 'stylesheet',
  subdocument: 'sub_frame',
  sub_frame: 'sub_frame',
  iframe: 'sub_frame',
  xmlhttprequest: 'xmlhttprequest',
  xhr: 'xmlhttprequest',
  media: 'media',
  font: 'font',
  ping: 'ping',
  websocket: 'websocket',
  other: 'other',
  document: 'main_frame',
  main_frame: 'main_frame'
};

const DEFAULT_CUSTOM_RESOURCE_TYPES = [
  'script',
  'sub_frame',
  'image',
  'xmlhttprequest',
  'media',
  'ping',
  'stylesheet',
  'font',
  'other'
];

function isAsciiPrintable(str) {
  return /^[\x20-\x7E]+$/.test(str);
}

/**
 * Parses custom rules (ABP/EasyList style network filters, plain domains, or cosmetic ## selectors).
 */
export function compileCustomRules(rawRules = []) {
  const dnrRules = [];
  const cosmeticRules = [];
  const errors = [];
  let nextId = RULE_ID_RANGES.CUSTOM.min;

  const lines = Array.isArray(rawRules) ? rawRules : String(rawRules).split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = String(lines[i]).trim();
    if (!line || line.startsWith('!') || (line.startsWith('#') && !line.startsWith('##'))) {
      continue;
    }

    // Cosmetic rule: [domains]##selector
    const cosmeticIdx = line.indexOf('##');
    if (cosmeticIdx !== -1 && !line.startsWith('@@')) {
      const domainPart = line.slice(0, cosmeticIdx).trim();
      const selector = line.slice(cosmeticIdx + 2).trim();
      if (!selector) {
        errors.push(`Line ${i + 1}: empty CSS selector`);
        continue;
      }

      const includeDomains = [];
      const excludeDomains = [];
      if (domainPart) {
        for (const rawDom of domainPart.split(',')) {
          const trimmed = rawDom.trim();
          if (!trimmed) continue;
          if (trimmed.startsWith('~')) {
            const norm = normalizeDomain(trimmed.slice(1));
            if (norm) excludeDomains.push(norm);
          } else {
            const norm = normalizeDomain(trimmed);
            if (norm) includeDomains.push(norm);
          }
        }
      }

      cosmeticRules.push({
        domains: includeDomains.length > 0 ? includeDomains : null,
        excludedDomains: excludeDomains,
        selector
      });
      continue;
    }

    // Network rule
    if (nextId > RULE_ID_RANGES.CUSTOM.max) {
      errors.push('Maximum custom network rule limit reached');
      break;
    }

    let isAllow = false;
    let patternPart = line;
    if (patternPart.startsWith('@@')) {
      isAllow = true;
      patternPart = patternPart.slice(2).trim();
    }

    let optionsPart = '';
    const dollarIdx = patternPart.lastIndexOf('$');
    if (dollarIdx > 0) {
      optionsPart = patternPart.slice(dollarIdx + 1).trim();
      patternPart = patternPart.slice(0, dollarIdx).trim();
    }

    // Support plain domain lines like "ads.example.com"
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(patternPart)) {
      patternPart = `||${patternPart.toLowerCase()}^`;
    }

    if (!patternPart || !isAsciiPrintable(patternPart)) {
      errors.push(`Line ${i + 1}: invalid filter pattern`);
      continue;
    }

    const condition = {
      urlFilter: patternPart,
      resourceTypes: [...DEFAULT_CUSTOM_RESOURCE_TYPES]
    };

    if (optionsPart) {
      const opts = optionsPart.split(',').map((o) => o.trim().toLowerCase()).filter(Boolean);
      const types = [];
      const initiatorDomains = [];
      const excludedInitiatorDomains = [];

      for (const opt of opts) {
        if (opt === 'third-party' || opt === '3p') {
          condition.domainType = 'thirdParty';
        } else if (opt === 'first-party' || opt === '1p' || opt === '~third-party') {
          condition.domainType = 'firstParty';
        } else if (opt.startsWith('domain=')) {
          const domList = opt.slice(7).split('|');
          for (const d of domList) {
            if (d.startsWith('~')) {
              const norm = normalizeDomain(d.slice(1));
              if (norm) excludedInitiatorDomains.push(norm);
            } else {
              const norm = normalizeDomain(d);
              if (norm) initiatorDomains.push(norm);
            }
          }
        } else if (RESOURCE_TYPE_MAP[opt]) {
          types.push(RESOURCE_TYPE_MAP[opt]);
        }
      }

      if (types.length > 0) condition.resourceTypes = Array.from(new Set(types));
      if (initiatorDomains.length > 0) condition.initiatorDomains = initiatorDomains;
      if (excludedInitiatorDomains.length > 0) {
        condition.excludedInitiatorDomains = excludedInitiatorDomains;
      }
    }

    dnrRules.push({
      id: nextId++,
      priority: isAllow ? 5000 : 10,
      action: { type: isAllow ? 'allow' : 'block' },
      condition
    });
  }

  return { dnrRules, cosmeticRules, errors };
}

let cachedStaticRules = null;

/**
 * Loads and caches the bundled rules/rules.json metadata by category.
 */
export async function getStaticRulesByCategory() {
  if (cachedStaticRules) return cachedStaticRules;

  const grouped = {
    blockBanners: [],
    blockTrackers: [],
    blockVideoAds: [],
    blockPopups: []
  };

  try {
    const url = chrome.runtime.getURL('rules/rules.json');
    const resp = await fetch(url);
    const rules = await resp.json();
    for (const rule of rules) {
      const id = rule.id;
      if (id >= RULE_ID_RANGES.BANNERS.min && id <= RULE_ID_RANGES.BANNERS.max) {
        grouped.blockBanners.push(id);
      } else if (id >= RULE_ID_RANGES.TRACKERS.min && id <= RULE_ID_RANGES.TRACKERS.max) {
        grouped.blockTrackers.push(id);
      } else if (id >= RULE_ID_RANGES.VIDEO.min && id <= RULE_ID_RANGES.VIDEO.max) {
        grouped.blockVideoAds.push(id);
      } else if (id >= RULE_ID_RANGES.POPUPS.min && id <= RULE_ID_RANGES.POPUPS.max) {
        grouped.blockPopups.push(id);
      }
    }
    cachedStaticRules = grouped;
  } catch (err) {
    console.warn('[AdShield] Could not inspect static rules.json:', err);
  }

  return grouped;
}

/**
 * Builds high-priority DNR allow rules for a list of domains (whitelist or paused).
 */
function buildAllowRulesForDomains(domains, startId) {
  const rules = [];
  let nextId = startId;

  for (const rawDomain of domains) {
    const domain = normalizeDomain(rawDomain);
    if (!domain) continue;

    // Allow all requests inside frames belonging to this domain
    rules.push({
      id: nextId++,
      priority: 10000,
      action: { type: 'allowAllRequests' },
      condition: {
        urlFilter: `||${domain}^`,
        resourceTypes: ['main_frame', 'sub_frame']
      }
    });

    // Also allow subresource requests initiated from this domain
    rules.push({
      id: nextId++,
      priority: 10000,
      action: { type: 'allow' },
      condition: {
        initiatorDomains: [domain],
        resourceTypes: [
          'sub_frame',
          'stylesheet',
          'script',
          'image',
          'font',
          'object',
          'xmlhttprequest',
          'ping',
          'media',
          'websocket',
          'other'
        ]
      }
    });
  }

  return rules;
}

/**
 * Synchronizes static, dynamic, and session DNR rules with current AdShield settings.
 */
export async function syncAllDnrRules(settings) {
  const merged = { ...DEFAULT_SETTINGS, ...settings };

  // 1. Enable or disable static ruleset based on globalEnabled
  if (merged.globalEnabled) {
    await chrome.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds: [STATIC_RULESET_ID]
    });

    // Toggle static rule categories when Chrome supports updateStaticRules (Chrome 111+)
    if (typeof chrome.declarativeNetRequest.updateStaticRules === 'function') {
      const grouped = await getStaticRulesByCategory();
      const enableRuleIds = [];
      const disableRuleIds = [];

      for (const [settingKey, ids] of Object.entries(grouped)) {
        if (merged[settingKey]) {
          enableRuleIds.push(...ids);
        } else {
          disableRuleIds.push(...ids);
        }
      }

      if (enableRuleIds.length > 0 || disableRuleIds.length > 0) {
        await chrome.declarativeNetRequest.updateStaticRules({
          rulesetId: STATIC_RULESET_ID,
          enableRuleIds,
          disableRuleIds
        });
      }
    }
  } else {
    await chrome.declarativeNetRequest.updateEnabledRulesets({
      disableRulesetIds: [STATIC_RULESET_ID]
    });
  }

  // 2. Compile and cache custom rules + whitelist dynamic rules
  const compiled = compileCustomRules(merged.customRules);
  await chrome.storage.local.set({
    [STORAGE_KEYS.FILTER_CACHE]: {
      cosmeticRules: compiled.cosmeticRules,
      compiledAt: Date.now()
    }
  });

  const existingDynamic = await chrome.declarativeNetRequest.getDynamicRules();
  const removeDynamicIds = existingDynamic.map((r) => r.id);

  const addDynamicRules = [];
  if (merged.globalEnabled) {
    addDynamicRules.push(...compiled.dnrRules);
    addDynamicRules.push(
      ...buildAllowRulesForDomains(merged.whitelist || [], RULE_ID_RANGES.WHITELIST.min)
    );
  }

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: removeDynamicIds,
    addRules: addDynamicRules
  });

  // 3. Session rules for temporarily paused websites
  const now = Date.now();
  const activePausedDomains = Object.entries(merged.pausedSites || {})
    .filter(([, expiresAt]) => typeof expiresAt === 'number' && expiresAt > now)
    .map(([domain]) => domain);

  const existingSession = await chrome.declarativeNetRequest.getSessionRules();
  const removeSessionIds = existingSession.map((r) => r.id);
  const addSessionRules = merged.globalEnabled
    ? buildAllowRulesForDomains(activePausedDomains, RULE_ID_RANGES.PAUSED_SESSION.min)
    : [];

  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: removeSessionIds,
    addRules: addSessionRules
  });

  return compiled;
}
