import {
  STORAGE_KEYS,
  DEFAULT_SETTINGS,
  createDefaultStats,
  getDateKeys,
  normalizeDomain,
  isDomainMatched,
  getCategoryFromRuleId,
  compileCustomRules,
  getStaticRulesByCategory,
  syncAllDnrRules
} from '../filters/filter-manager.js';

const PAUSE_CLEANUP_ALARM = 'adshield_pause_cleanup';
const TAB_COUNTS_KEY = 'adshield_tab_counts';

const KNOWN_POPUP_AD_DOMAINS = [
  'popads.net',
  'popcash.net',
  'propellerads.com',
  'monetag.com',
  'alwingulla.com',
  'propu.sh',
  'adsterra.com',
  'topcreativeformat.com',
  'highperformanceformat.com',
  'exoclick.com',
  'realsrv.com',
  'clickadu.com',
  'hilltopads.net',
  'adcash.com',
  'clkrev.com',
  'juicyads.com',
  'trafficjunky.net',
  'onclickalgo.com',
  'richads.com',
  'pushground.com',
  'evadav.com',
  'galaksion.com',
  'ad-maven.com',
  'admaven.com',
  'popmyads.com',
  'tsyndicate.com',
  'tsyndicate.net',
  'magsrv.com',
  'onclasrv.com',
  'oclasrv.com',
  'dolohen.com',
  'plugrush.com',
  'ero-advertising.com',
  'traffichunt.com',
  'acscdn.com',
  'adtng.com',
  'doublepimp.com',
  'betteradsystem.com'
];

const AD_REDIRECT_PARAMS = new Set([
  'zoneid',
  'zone_id',
  'bannerid',
  'campaignid',
  'clickid',
  'click_id',
  'subid',
  'sub_id',
  'pubid',
  'aff_id',
  'offer_id',
  'placement_id',
  'ymid',
  'ad_id',
  'creative_id',
  'popunder'
]);

// Tracks newly opened child tabs briefly so delayed redirects to ad domains can be caught
const recentPopupCandidates = new Map();

function isPopupOrAdRedirectUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string' || !/^https?:/i.test(rawUrl)) return false;
  try {
    const parsed = new URL(rawUrl);
    const domain = normalizeDomain(parsed.hostname);
    if (domain && isDomainMatched(domain, KNOWN_POPUP_AD_DOMAINS)) {
      return true;
    }
    if (/\/(afu\.php|apu\.php|popunder|inpagepush|s2s\/|pop\.php|clk\.php)\b/i.test(parsed.pathname)) {
      return true;
    }
    let paramHits = 0;
    for (const key of parsed.searchParams.keys()) {
      if (AD_REDIRECT_PARAMS.has(key.toLowerCase())) {
        paramHits++;
        if (paramHits >= 2) return true;
      }
    }
  } catch {
    return false;
  }
  return false;
}

async function handlePotentialPopupTab(tabId, candidateUrl, openerTabId) {
  if (!tabId || !openerTabId || !isPopupOrAdRedirectUrl(candidateUrl)) return false;
  try {
    const [settings, openerTab] = await Promise.all([
      getSettings(),
      chrome.tabs.get(openerTabId).catch(() => null)
    ]);
    if (!settings.globalEnabled || (!settings.blockPopups && !settings.blockRedirects)) {
      return false;
    }
    if (!openerTab?.url || !/^https?:/i.test(openerTab.url)) return false;

    const openerStatus = getEffectiveSiteStatus(settings, openerTab.url);
    if (!openerStatus.effectiveEnabled) return false;

    const targetDomain = normalizeDomain(candidateUrl);
    if (targetDomain && openerStatus.domain && targetDomain === openerStatus.domain) {
      return false;
    }

    recentPopupCandidates.delete(tabId);
    await chrome.tabs.remove(tabId).catch(() => {});
    await chrome.tabs.update(openerTabId, { active: true }).catch(() => {});
    await recordBlockedEvents({
      tabId: openerTabId,
      domain: openerStatus.domain,
      countsByCategory: { popup: 1 }
    });
    return true;
  } catch {
    return false;
  }
}

// Serialize writes to storage so rapid block events never race
let writeQueue = Promise.resolve();
function enqueueStorageTask(fn) {
  const next = writeQueue.then(fn, fn);
  writeQueue = next.catch(() => {});
  return next;
}

async function getSettings() {
  const data = await chrome.storage.local.get(STORAGE_KEYS.SETTINGS);
  const stored = data[STORAGE_KEYS.SETTINGS] || {};
  return {
    ...DEFAULT_SETTINGS,
    ...stored,
    filterLists: {
      ...DEFAULT_SETTINGS.filterLists,
      ...(stored.filterLists || {})
    }
  };
}

async function getStats() {
  const data = await chrome.storage.local.get(STORAGE_KEYS.STATS);
  const base = createDefaultStats();
  const stored = data[STORAGE_KEYS.STATS] || {};
  const stats = {
    ...base,
    ...stored,
    dailyHistory: { ...(stored.dailyHistory || base.dailyHistory) },
    sitesProtected: { ...(stored.sitesProtected || {}) },
    categoryCounts: { ...base.categoryCounts, ...(stored.categoryCounts || {}) }
  };

  const { todayDate, weekKey } = getDateKeys();
  if (stats.todayDate !== todayDate) {
    stats.todayDate = todayDate;
    stats.todayBlocked = 0;
  }
  if (stats.weekKey !== weekKey) {
    stats.weekKey = weekKey;
    stats.weekBlocked = 0;
  }
  if (typeof stats.dailyHistory[todayDate] !== 'number') {
    stats.dailyHistory[todayDate] = stats.todayBlocked || 0;
  }

  // Prune history older than 30 days
  const keys = Object.keys(stats.dailyHistory).sort();
  if (keys.length > 30) {
    for (const oldKey of keys.slice(0, keys.length - 30)) {
      delete stats.dailyHistory[oldKey];
    }
  }

  return stats;
}

async function getTabCounts() {
  try {
    const data = await chrome.storage.session.get(TAB_COUNTS_KEY);
    return data[TAB_COUNTS_KEY] || {};
  } catch {
    return {};
  }
}

async function setTabCounts(counts) {
  try {
    await chrome.storage.session.set({ [TAB_COUNTS_KEY]: counts });
  } catch {
    // Ignore session storage errors in older environments
  }
}

function getEffectiveSiteStatus(settings, rawUrlOrDomain) {
  const domain = normalizeDomain(rawUrlOrDomain);
  const globalEnabled = Boolean(settings.globalEnabled);
  const isWhitelisted = domain ? isDomainMatched(domain, settings.whitelist) : false;

  let isPaused = false;
  let pauseExpiresAt = null;
  if (domain && settings.pausedSites) {
    for (const [pausedDomain, exp] of Object.entries(settings.pausedSites)) {
      if (exp > Date.now() && isDomainMatched(domain, [pausedDomain])) {
        isPaused = true;
        pauseExpiresAt = exp;
        break;
      }
    }
  }

  const effectiveEnabled = globalEnabled && !isWhitelisted && !isPaused;
  return {
    domain,
    globalEnabled,
    isWhitelisted,
    isPaused,
    pauseExpiresAt,
    effectiveEnabled
  };
}

async function getCosmeticSelectorsForDomain(domain) {
  const data = await chrome.storage.local.get(STORAGE_KEYS.FILTER_CACHE);
  const cache = data[STORAGE_KEYS.FILTER_CACHE];
  if (!cache || !Array.isArray(cache.cosmeticRules)) return [];

  const matched = [];
  for (const rule of cache.cosmeticRules) {
    if (rule.excludedDomains?.length && isDomainMatched(domain, rule.excludedDomains)) {
      continue;
    }
    if (!rule.domains || isDomainMatched(domain, rule.domains)) {
      matched.push(rule.selector);
    }
  }
  return matched;
}

async function updateTabBadge(tabId, domain, settingsOverride = null) {
  if (!tabId || tabId < 0) return;
  try {
    const settings = settingsOverride || (await getSettings());
    const status = getEffectiveSiteStatus(settings, domain);

    if (!status.effectiveEnabled) {
      await chrome.action.setBadgeText({ tabId, text: status.globalEnabled ? 'OFF' : '' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#475569' });
      return;
    }

    const tabCounts = await getTabCounts();
    const count = tabCounts[String(tabId)] || 0;
    const text = count > 999 ? '999+' : count > 0 ? String(count) : '';
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#7c3aed' });
  } catch {
    // Tab may have been closed
  }
}

async function recordBlockedEvents({ tabId, domain, countsByCategory }) {
  const totalAdd = Object.values(countsByCategory).reduce((sum, n) => sum + (Number(n) || 0), 0);
  if (totalAdd <= 0) return;

  await enqueueStorageTask(async () => {
    const stats = await getStats();
    const { todayDate, weekKey } = getDateKeys();

    stats.totalBlocked += totalAdd;
    stats.todayBlocked += totalAdd;
    stats.weekBlocked += totalAdd;
    stats.todayDate = todayDate;
    stats.weekKey = weekKey;
    stats.dailyHistory[todayDate] = (stats.dailyHistory[todayDate] || 0) + totalAdd;

    if (domain) {
      stats.sitesProtected[domain] = (stats.sitesProtected[domain] || 0) + totalAdd;
    }

    for (const [cat, amount] of Object.entries(countsByCategory)) {
      const n = Number(amount) || 0;
      if (n > 0 && Object.prototype.hasOwnProperty.call(stats.categoryCounts, cat)) {
        stats.categoryCounts[cat] += n;
      }
    }

    await chrome.storage.local.set({ [STORAGE_KEYS.STATS]: stats });

    if (tabId && tabId > 0) {
      const tabCounts = await getTabCounts();
      const key = String(tabId);
      tabCounts[key] = (tabCounts[key] || 0) + totalAdd;
      await setTabCounts(tabCounts);
      await updateTabBadge(tabId, domain);
    }
  });
}

async function pruneExpiredPauses() {
  let changed = false;
  let settings = await getSettings();
  const now = Date.now();
  const nextPaused = {};

  for (const [domain, exp] of Object.entries(settings.pausedSites || {})) {
    if (typeof exp === 'number' && exp > now) {
      nextPaused[domain] = exp;
    } else {
      changed = true;
    }
  }

  if (changed) {
    settings = { ...settings, pausedSites: nextPaused };
    await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: settings });
    await syncAllDnrRules(settings);
    await broadcastConfigToTabs(settings);
  }
}

async function broadcastConfigToTabs(settings, filterDomain = null) {
  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (!tab.id || !tab.url || !/^https?:/i.test(tab.url)) continue;
      const tabDomain = normalizeDomain(tab.url);
      if (filterDomain && !isDomainMatched(tabDomain, [filterDomain])) continue;

      const status = getEffectiveSiteStatus(settings, tabDomain);
      const customCosmeticSelectors = status.effectiveEnabled
        ? await getCosmeticSelectorsForDomain(tabDomain)
        : [];

      await updateTabBadge(tab.id, tabDomain, settings);

      chrome.tabs
        .sendMessage(tab.id, {
          type: 'CONFIG_UPDATED',
          payload: {
            ...status,
            settings,
            customCosmeticSelectors
          }
        })
        .catch(() => {
          // Content script may not be loaded on restricted or suspended tabs
        });
    }
  } catch {
    // Ignore tab broadcast errors
  }
}

async function initializeExtension() {
  await enqueueStorageTask(async () => {
    const existing = await chrome.storage.local.get([
      STORAGE_KEYS.SETTINGS,
      STORAGE_KEYS.STATS
    ]);

    let settings = existing[STORAGE_KEYS.SETTINGS];
    if (!settings) {
      settings = { ...DEFAULT_SETTINGS };
      const nowIso = new Date().toISOString();
      for (const list of Object.values(settings.filterLists)) {
        list.lastUpdated = nowIso;
      }
      await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: settings });
    } else {
      settings = await getSettings();
    }

    if (!existing[STORAGE_KEYS.STATS]) {
      await chrome.storage.local.set({ [STORAGE_KEYS.STATS]: createDefaultStats() });
    }

    await syncAllDnrRules(settings);
  });

  await pruneExpiredPauses();

  chrome.alarms.create(PAUSE_CLEANUP_ALARM, { periodInMinutes: 1 });
}

chrome.runtime.onInstalled.addListener(() => {
  initializeExtension().catch((err) => console.error('[AdShield] Init error:', err));
});

chrome.runtime.onStartup.addListener(() => {
  initializeExtension().catch((err) => console.error('[AdShield] Startup error:', err));
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === PAUSE_CLEANUP_ALARM) {
    pruneExpiredPauses().catch((err) => console.error('[AdShield] Alarm cleanup error:', err));
  }
});

// Track network-level blocks when declarativeNetRequestFeedback is active
if (chrome.declarativeNetRequest.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    const ruleId = info.rule?.ruleId;
    if (!ruleId || (ruleId >= 10000 && ruleId < 20000) || ruleId >= 30000) {
      // Ignore allow rules (whitelist / pause)
      return;
    }

    const tabId = info.request?.tabId;
    const initiator = info.request?.initiator || info.request?.url || '';
    const domain = normalizeDomain(initiator);
    const category = getCategoryFromRuleId(ruleId);

    recordBlockedEvents({
      tabId,
      domain,
      countsByCategory: { [category]: 1 }
    }).catch(() => {});
  });
}

// Guard against popup/ad-redirect tabs that slip past in-page interceptors
chrome.tabs.onCreated.addListener((tab) => {
  if (!tab?.id || !tab.openerTabId) return;
  const now = Date.now();
  recentPopupCandidates.set(tab.id, { openerTabId: tab.openerTabId, createdAt: now });
  for (const [id, info] of recentPopupCandidates.entries()) {
    if (now - info.createdAt > 8000) {
      recentPopupCandidates.delete(id);
    }
  }
  const candidateUrl = tab.pendingUrl || tab.url || '';
  if (candidateUrl) {
    handlePotentialPopupTab(tab.id, candidateUrl, tab.openerTabId).catch(() => {});
  }
});

// Reset per-tab counter on top-level navigation and catch delayed popup-tab redirects
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const candidateUrl = changeInfo.url || tab?.pendingUrl || '';
  const candidateInfo = recentPopupCandidates.get(tabId);
  if (candidateInfo && candidateUrl) {
    if (Date.now() - candidateInfo.createdAt <= 8000) {
      handlePotentialPopupTab(tabId, candidateUrl, candidateInfo.openerTabId).then((closed) => {
        if (closed) return;
      }).catch(() => {});
    } else {
      recentPopupCandidates.delete(tabId);
    }
  }

  if (changeInfo.status === 'loading' && changeInfo.url) {
    enqueueStorageTask(async () => {
      const tabCounts = await getTabCounts();
      tabCounts[String(tabId)] = 0;
      await setTabCounts(tabCounts);
      await updateTabBadge(tabId, changeInfo.url);
    }).catch(() => {});
  } else if (changeInfo.status === 'complete' && tab?.url) {
    updateTabBadge(tabId, tab.url).catch(() => {});
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  recentPopupCandidates.delete(tabId);
  enqueueStorageTask(async () => {
    const tabCounts = await getTabCounts();
    delete tabCounts[String(tabId)];
    await setTabCounts(tabCounts);
  }).catch(() => {});
});

async function getActiveTabInfo(settings, tabCounts) {
  try {
    let [activeTab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (!activeTab) {
      [activeTab] = await chrome.tabs.query({ active: true });
    }
    let targetTab = activeTab;

    // When dashboard or options is active, look for the most recent regular web tab
    if (!targetTab || !targetTab.url || !/^https?:/i.test(targetTab.url)) {
      const allTabs = await chrome.tabs.query({});
      targetTab =
        allTabs.find((t) => t.active && t.url && /^https?:/i.test(t.url)) ||
        allTabs.find((t) => t.url && /^https?:/i.test(t.url)) ||
        activeTab;
    }

    if (!targetTab || !targetTab.url || !/^https?:/i.test(targetTab.url)) {
      return {
        tabId: targetTab?.id || null,
        url: targetTab?.url || '',
        domain: '',
        tabBlocked: 0,
        status: getEffectiveSiteStatus(settings, '')
      };
    }

    const status = getEffectiveSiteStatus(settings, targetTab.url);
    return {
      tabId: targetTab.id,
      url: targetTab.url,
      domain: status.domain,
      tabBlocked: tabCounts[String(targetTab.id)] || 0,
      status
    };
  } catch {
    return {
      tabId: null,
      url: '',
      domain: '',
      tabBlocked: 0,
      status: getEffectiveSiteStatus(settings, '')
    };
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const handle = async () => {
    const { type, payload = {} } = message || {};

    switch (type) {
      case 'GET_SITE_CONFIG': {
        const settings = await getSettings();
        const urlOrDomain = payload.url || sender?.tab?.url || '';
        const status = getEffectiveSiteStatus(settings, urlOrDomain);
        const customCosmeticSelectors = status.effectiveEnabled
          ? await getCosmeticSelectorsForDomain(status.domain)
          : [];
        return {
          ...status,
          settings,
          customCosmeticSelectors
        };
      }

      case 'REPORT_DOM_BLOCKS': {
        const domain = normalizeDomain(payload.domain || sender?.tab?.url || '');
        const tabId = sender?.tab?.id || null;
        const countsByCategory = payload.countsByCategory || {};
        await recordBlockedEvents({ tabId, domain, countsByCategory });
        return { ok: true };
      }

      case 'GET_STATE': {
        await pruneExpiredPauses();
        const [settings, stats, tabCounts] = await Promise.all([
          getSettings(),
          getStats(),
          getTabCounts()
        ]);
        const currentTab = await getActiveTabInfo(settings, tabCounts);
        return { settings, stats, currentTab };
      }

      case 'TOGGLE_GLOBAL': {
        return enqueueStorageTask(async () => {
          const settings = await getSettings();
          const nextEnabled =
            typeof payload.enabled === 'boolean' ? payload.enabled : !settings.globalEnabled;
          const updated = { ...settings, globalEnabled: nextEnabled };
          await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: updated });
          await syncAllDnrRules(updated);
          await broadcastConfigToTabs(updated);
          return { ok: true, settings: updated };
        });
      }

      case 'UPDATE_SETTINGS': {
        return enqueueStorageTask(async () => {
          const settings = await getSettings();
          const updated = {
            ...settings,
            ...payload,
            whitelist: Array.isArray(payload.whitelist)
              ? Array.from(new Set(payload.whitelist.map(normalizeDomain).filter(Boolean)))
              : settings.whitelist,
            customRules: Array.isArray(payload.customRules)
              ? payload.customRules
              : settings.customRules
          };
          await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: updated });
          const compiled = await syncAllDnrRules(updated);
          await broadcastConfigToTabs(updated);
          return { ok: true, settings: updated, compileErrors: compiled.errors };
        });
      }

      case 'TOGGLE_WHITELIST': {
        return enqueueStorageTask(async () => {
          const domain = normalizeDomain(payload.domain);
          if (!domain) return { ok: false, error: 'Invalid domain' };

          const settings = await getSettings();
          const list = new Set((settings.whitelist || []).map(normalizeDomain).filter(Boolean));
          const shouldWhitelist =
            typeof payload.whitelisted === 'boolean' ? payload.whitelisted : !list.has(domain);

          if (shouldWhitelist) {
            list.add(domain);
          } else {
            list.delete(domain);
          }

          const updated = { ...settings, whitelist: Array.from(list).sort() };
          await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: updated });
          await syncAllDnrRules(updated);
          await broadcastConfigToTabs(updated, domain);
          return { ok: true, settings: updated, whitelisted: shouldWhitelist };
        });
      }

      case 'PAUSE_SITE': {
        return enqueueStorageTask(async () => {
          const domain = normalizeDomain(payload.domain);
          if (!domain) return { ok: false, error: 'Invalid domain' };

          const minutes = Number(payload.minutes) > 0 ? Number(payload.minutes) : 30;
          const settings = await getSettings();
          const pausedSites = { ...(settings.pausedSites || {}) };
          pausedSites[domain] = Date.now() + minutes * 60 * 1000;

          const updated = { ...settings, pausedSites };
          await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: updated });
          await syncAllDnrRules(updated);
          await broadcastConfigToTabs(updated, domain);
          return { ok: true, settings: updated, expiresAt: pausedSites[domain] };
        });
      }

      case 'RESUME_SITE': {
        return enqueueStorageTask(async () => {
          const domain = normalizeDomain(payload.domain);
          if (!domain) return { ok: false, error: 'Invalid domain' };

          const settings = await getSettings();
          const pausedSites = { ...(settings.pausedSites || {}) };
          delete pausedSites[domain];
          // Also remove if a matching parent/child key existed
          for (const key of Object.keys(pausedSites)) {
            if (isDomainMatched(domain, [key])) delete pausedSites[key];
          }

          const updated = { ...settings, pausedSites };
          await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: updated });
          await syncAllDnrRules(updated);
          await broadcastConfigToTabs(updated, domain);
          return { ok: true, settings: updated };
        });
      }

      case 'CLEAR_STATS': {
        return enqueueStorageTask(async () => {
          const freshStats = createDefaultStats();
          await chrome.storage.local.set({ [STORAGE_KEYS.STATS]: freshStats });
          await setTabCounts({});
          const settings = await getSettings();
          await broadcastConfigToTabs(settings);
          return { ok: true, stats: freshStats };
        });
      }

      case 'RESET_SETTINGS': {
        return enqueueStorageTask(async () => {
          const fresh = {
            ...DEFAULT_SETTINGS,
            filterLists: structuredClone(DEFAULT_SETTINGS.filterLists)
          };
          const nowIso = new Date().toISOString();
          for (const list of Object.values(fresh.filterLists)) {
            list.lastUpdated = nowIso;
          }
          await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: fresh });
          await syncAllDnrRules(fresh);
          await broadcastConfigToTabs(fresh);
          return { ok: true, settings: fresh };
        });
      }

      case 'EXPORT_DATA': {
        const [settings, stats] = await Promise.all([getSettings(), getStats()]);
        return {
          ok: true,
          bundle: {
            app: 'AdShield',
            version: '1.0.0',
            exportedAt: new Date().toISOString(),
            settings: {
              globalEnabled: settings.globalEnabled,
              blockTrackers: settings.blockTrackers,
              blockPopups: settings.blockPopups,
              blockRedirects: settings.blockRedirects,
              blockVideoAds: settings.blockVideoAds,
              blockBanners: settings.blockBanners,
              blockSponsored: settings.blockSponsored,
              whitelist: settings.whitelist,
              customRules: settings.customRules
            },
            statsSummary: {
              totalBlocked: stats.totalBlocked
            }
          }
        };
      }

      case 'IMPORT_DATA': {
        return enqueueStorageTask(async () => {
          const incoming = payload.bundle?.settings || payload.bundle;
          if (!incoming || typeof incoming !== 'object') {
            return { ok: false, error: 'Invalid AdShield backup format.' };
          }
          const current = await getSettings();
          const merged = {
            ...current,
            globalEnabled:
              typeof incoming.globalEnabled === 'boolean'
                ? incoming.globalEnabled
                : current.globalEnabled,
            blockTrackers:
              typeof incoming.blockTrackers === 'boolean'
                ? incoming.blockTrackers
                : current.blockTrackers,
            blockPopups:
              typeof incoming.blockPopups === 'boolean'
                ? incoming.blockPopups
                : current.blockPopups,
            blockRedirects:
              typeof incoming.blockRedirects === 'boolean'
                ? incoming.blockRedirects
                : current.blockRedirects,
            blockVideoAds:
              typeof incoming.blockVideoAds === 'boolean'
                ? incoming.blockVideoAds
                : current.blockVideoAds,
            blockBanners:
              typeof incoming.blockBanners === 'boolean'
                ? incoming.blockBanners
                : current.blockBanners,
            blockSponsored:
              typeof incoming.blockSponsored === 'boolean'
                ? incoming.blockSponsored
                : current.blockSponsored,
            whitelist: Array.isArray(incoming.whitelist)
              ? Array.from(new Set(incoming.whitelist.map(normalizeDomain).filter(Boolean))).sort()
              : current.whitelist,
            customRules: Array.isArray(incoming.customRules)
              ? incoming.customRules.map(String)
              : current.customRules
          };

          await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: merged });
          const compiled = await syncAllDnrRules(merged);
          await broadcastConfigToTabs(merged);
          return { ok: true, settings: merged, compileErrors: compiled.errors };
        });
      }

      case 'REFRESH_FILTER_LISTS': {
        return enqueueStorageTask(async () => {
          const settings = await getSettings();
          const grouped = await getStaticRulesByCategory();
          const nowIso = new Date().toISOString();

          const updatedLists = {
            easylist: {
              ...settings.filterLists.easylist,
              ruleCount: grouped.blockBanners.length,
              lastUpdated: nowIso
            },
            easyprivacy: {
              ...settings.filterLists.easyprivacy,
              ruleCount: grouped.blockTrackers.length,
              lastUpdated: nowIso
            },
            youtube: {
              ...settings.filterLists.youtube,
              ruleCount: grouped.blockVideoAds.length,
              lastUpdated: nowIso
            },
            popups: {
              ...settings.filterLists.popups,
              ruleCount: grouped.blockPopups.length,
              lastUpdated: nowIso
            }
          };

          const updated = { ...settings, filterLists: updatedLists };
          await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: updated });
          await syncAllDnrRules(updated);
          return { ok: true, settings: updated };
        });
      }

      case 'VALIDATE_CUSTOM_RULES': {
        const compiled = compileCustomRules(payload.customRules || []);
        return {
          ok: true,
          networkCount: compiled.dnrRules.length,
          cosmeticCount: compiled.cosmeticRules.length,
          errors: compiled.errors
        };
      }

      default:
        return { ok: false, error: `Unknown message type: ${type}` };
    }
  };

  handle()
    .then((res) => sendResponse(res))
    .catch((err) => {
      console.error('[AdShield] Message handler error:', err);
      sendResponse({ ok: false, error: err?.message || 'Internal error' });
    });

  return true;
});
