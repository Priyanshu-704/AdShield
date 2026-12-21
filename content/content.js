/**
 * AdShield Content Script Coordinator
 * Syncs site configuration with background service worker, updates CSS attribute gates,
 * delegates to YouTube or Generic ad blockers, and batches DOM block statistics.
 */
(() => {
  if (window.__adshieldContentInitialized) return;
  window.__adshieldContentInitialized = true;

  const domain = (location.hostname || '').toLowerCase();
  const pendingCounts = {
    video: 0,
    banner: 0,
    popup: 0,
    sponsored: 0
  };
  let flushTimer = null;
  let currentConfig = null;
  let controller = null;
  let customStyleEl = null;
  let contextInvalidated = false;

  function isContextValid() {
    if (contextInvalidated) return false;
    try {
      return Boolean(typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.id);
    } catch {
      return false;
    }
  }

  function handleContextInvalidated() {
    if (contextInvalidated) return;
    contextInvalidated = true;
    if (flushTimer) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    pendingCounts.video = 0;
    pendingCounts.banner = 0;
    pendingCounts.popup = 0;
    pendingCounts.sponsored = 0;
    window.removeEventListener('adshield:blocked', onPageBlocked);
    window.removeEventListener('pagehide', flushBlockedCounts, { capture: true });
    if (controller && typeof controller.stop === 'function') {
      controller.stop();
    }
  }

  function safeSendMessage(message) {
    if (!isContextValid()) {
      handleContextInvalidated();
      return Promise.resolve(undefined);
    }
    try {
      const result = chrome.runtime.sendMessage(message);
      if (result && typeof result.catch === 'function') {
        return result.catch((err) => {
          if (err?.message?.includes('Extension context invalidated')) {
            handleContextInvalidated();
          }
          return undefined;
        });
      }
      return Promise.resolve(result);
    } catch {
      handleContextInvalidated();
      return Promise.resolve(undefined);
    }
  }

  function applyCustomCosmeticRules(config) {
    const selectors = config?.effectiveEnabled ? config.customCosmeticSelectors : null;
    if (!selectors || selectors.length === 0) {
      if (customStyleEl) {
        customStyleEl.remove();
        customStyleEl = null;
      }
      return;
    }

    const validSelectors = [];
    for (const sel of selectors) {
      try {
        document.createDocumentFragment().querySelector(sel);
        validSelectors.push(sel);
      } catch {
        // Ignore invalid custom CSS selector
      }
    }

    if (validSelectors.length === 0) {
      if (customStyleEl) {
        customStyleEl.remove();
        customStyleEl = null;
      }
      return;
    }

    if (!customStyleEl) {
      customStyleEl = document.createElement('style');
      customStyleEl.id = 'adshield-custom-cosmetic';
    }
    customStyleEl.textContent = `${validSelectors.join(',\n')} { display: none !important; visibility: hidden !important; }`;
    const target = document.head || document.documentElement;
    if (target && !customStyleEl.isConnected) {
      target.appendChild(customStyleEl);
    }
  }

  function flushBlockedCounts() {
    if (flushTimer) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    if (!isContextValid()) {
      handleContextInvalidated();
      return;
    }
    const total =
      pendingCounts.video +
      pendingCounts.banner +
      pendingCounts.popup +
      pendingCounts.sponsored;
    if (total <= 0) return;

    const payload = {
      domain,
      countsByCategory: { ...pendingCounts }
    };
    pendingCounts.video = 0;
    pendingCounts.banner = 0;
    pendingCounts.popup = 0;
    pendingCounts.sponsored = 0;

    safeSendMessage({ type: 'REPORT_DOM_BLOCKS', payload });
  }

  function recordBlock(category, amount = 1) {
    if (!isContextValid()) {
      handleContextInvalidated();
      return;
    }
    const key = Object.prototype.hasOwnProperty.call(pendingCounts, category)
      ? category
      : 'banner';
    pendingCounts[key] += amount;

    if (!flushTimer) {
      flushTimer = setTimeout(flushBlockedCounts, 800);
    }
  }

  function applyDocumentGates(config) {
    const root = document.documentElement;
    if (!root) return;

    if (!config || !config.effectiveEnabled) {
      root.removeAttribute('data-adshield');
      root.removeAttribute('data-adshield-banners');
      root.removeAttribute('data-adshield-sponsored');
      root.removeAttribute('data-adshield-video');
    } else {
      root.setAttribute('data-adshield', 'active');
      root.setAttribute('data-adshield-banners', config.settings.blockBanners ? '1' : '0');
      root.setAttribute(
        'data-adshield-sponsored',
        config.settings.blockSponsored ? '1' : '0'
      );
      root.setAttribute('data-adshield-video', config.settings.blockVideoAds ? '1' : '0');
    }

    // Propagate settings to MAIN-world page-interceptor.js
    try {
      window.dispatchEvent(
        new CustomEvent('adshield:config', {
          detail: {
            effectiveEnabled: Boolean(config?.effectiveEnabled),
            blockVideoAds: Boolean(config?.settings?.blockVideoAds),
            blockPopups: Boolean(config?.settings?.blockPopups),
            blockRedirects: Boolean(config?.settings?.blockRedirects)
          }
        })
      );
    } catch {
      // Ignore event errors
    }
  }

  function applyConfig(config) {
    currentConfig = config;
    applyDocumentGates(config);
    applyCustomCosmeticRules(config);

    if (!controller) {
      if (window.AdShieldYouTube) {
        controller = new window.AdShieldYouTube(recordBlock);
      } else if (window.AdShieldGeneric) {
        controller = new window.AdShieldGeneric(recordBlock);
      }
      if (controller) {
        controller.start(config);
      }
    } else {
      controller.updateConfig(config);
    }
  }

  // Listen for blocks reported from MAIN-world page-interceptor.js
  function onPageBlocked(event) {
    if (contextInvalidated || !currentConfig?.effectiveEnabled) return;
    const category = event?.detail?.category || 'popup';
    const count = Number(event?.detail?.count) || 1;
    recordBlock(category, count);
  }
  window.addEventListener('adshield:blocked', onPageBlocked);

  // Listen for live config updates from popup / dashboard / options
  if (isContextValid()) {
    try {
      chrome.runtime.onMessage.addListener((message) => {
        if (contextInvalidated) return;
        if (message?.type === 'CONFIG_UPDATED' && message.payload) {
          applyConfig(message.payload);
        }
      });
    } catch {
      handleContextInvalidated();
    }
  }

  // Initial config fetch
  safeSendMessage({
    type: 'GET_SITE_CONFIG',
    payload: { url: location.href }
  }).then((config) => {
    if (config && !contextInvalidated) {
      applyConfig(config);
    }
  });

  // Flush remaining counts cleanly before page unload
  if (!contextInvalidated) {
    window.addEventListener('pagehide', flushBlockedCounts, { capture: true });
  }
})();
