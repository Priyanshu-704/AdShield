/**
 * AdShield Page Interceptor (MAIN world, document_start)
 * Handles JS-engine-level YouTube ad payload pruning, popup/popunder blocking,
 * and unwanted notification prompt suppression based on config from content.js.
 */
(() => {
  if (window.__adshieldMainInstalled) return;
  window.__adshieldMainInstalled = true;

  const hostname = (location.hostname || '').toLowerCase();
  const isYouTube =
    hostname === 'youtube.com' ||
    hostname.endsWith('.youtube.com') ||
    hostname === 'youtu.be';

  const config = {
    enabled: true,
    blockVideoAds: true,
    blockPopups: true,
    isYouTube
  };

  window.addEventListener('adshield:config', (event) => {
    const detail = event?.detail;
    if (!detail || typeof detail !== 'object') return;
    config.enabled = Boolean(detail.effectiveEnabled);
    config.blockVideoAds = Boolean(detail.blockVideoAds);
    config.blockPopups = Boolean(detail.blockPopups);
  });

  function reportBlocked(category, count = 1) {
    try {
      window.dispatchEvent(
        new CustomEvent('adshield:blocked', {
          detail: { category, count }
        })
      );
    } catch {
      // Ignore event dispatch failures
    }
  }

  // Track trusted user gestures to distinguish legitimate clicks from pop-under scripts
  let lastUserGestureAt = 0;
  const markGesture = (e) => {
    if (e && e.isTrusted) {
      lastUserGestureAt = Date.now();
    }
  };
  window.addEventListener('pointerdown', markGesture, { capture: true, passive: true });
  window.addEventListener('touchstart', markGesture, { capture: true, passive: true });
  window.addEventListener('touchend', markGesture, { capture: true, passive: true });
  window.addEventListener('keydown', markGesture, { capture: true, passive: true });
  window.addEventListener('click', markGesture, { capture: true, passive: true });

  // ---------------------------------------------------------------------------
  // 1. Pop-up, Pop-under & Unwanted Notification Prompt Protection
  // ---------------------------------------------------------------------------
  const POPUP_AD_DOMAINS = [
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
    'doubleclick.net',
    'googlesyndication.com'
  ];

  function isKnownPopupAdUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return false;
    const lower = rawUrl.toLowerCase();
    return POPUP_AD_DOMAINS.some((dom) => lower.includes(dom));
  }

  function createDummyWindow() {
    const noop = () => {};
    return {
      closed: true,
      close: noop,
      focus: noop,
      blur: noop,
      postMessage: noop,
      location: { href: 'about:blank', replace: noop, assign: noop },
      document: { open: noop, write: noop, writeln: noop, close: noop }
    };
  }

  const nativeWindowOpen = window.open.bind(window);
  window.open = function adshieldWindowOpen(url, target, features) {
    if (config.enabled && config.blockPopups) {
      const urlStr = url ? String(url) : '';
      const timeSinceGesture = Date.now() - lastUserGestureAt;
      const hasRecentGesture = timeSinceGesture <= 1500;

      if (isKnownPopupAdUrl(urlStr)) {
        reportBlocked('popup', 1);
        return createDummyWindow();
      }

      // Block unsolicited popups or suspicious blank popunders without recent gesture
      if (!hasRecentGesture) {
        let isThirdPartyOrBlank = !urlStr || urlStr === 'about:blank';
        if (!isThirdPartyOrBlank) {
          try {
            const parsed = new URL(urlStr, location.href);
            isThirdPartyOrBlank = parsed.hostname !== location.hostname;
          } catch {
            isThirdPartyOrBlank = true;
          }
        }
        if (isThirdPartyOrBlank) {
          reportBlocked('popup', 1);
          return createDummyWindow();
        }
      }
    }

    const opened = nativeWindowOpen(url, target, features);
    // Guard against pop-under focus theft
    if (opened && config.enabled && config.blockPopups) {
      try {
        const origBlur = opened.blur;
        opened.blur = function () {
          reportBlocked('popup', 1);
        };
        if (typeof origBlur === 'function') {
          // Keep reference unused to neutralize popunder blur tricks
        }
      } catch {
        // Cross-origin access may throw, which is expected
      }
    }
    return opened;
  };

  if (typeof Notification !== 'undefined' && typeof Notification.requestPermission === 'function') {
    const nativeRequestPermission = Notification.requestPermission.bind(Notification);
    Notification.requestPermission = function adshieldNotificationPermission(callback) {
      if (config.enabled && config.blockPopups) {
        const hasRecentGesture = Date.now() - lastUserGestureAt <= 1500;
        if (!hasRecentGesture) {
          reportBlocked('popup', 1);
          if (typeof callback === 'function') {
            try {
              callback('default');
            } catch {
              // Ignore
            }
          }
          return Promise.resolve('default');
        }
      }
      return nativeRequestPermission(callback);
    };
  }

  // ---------------------------------------------------------------------------
  // 2. YouTube Player & Feed Ad Payload Stripping
  // ---------------------------------------------------------------------------
  if (isYouTube) {
    const AD_KEYS = ['adPlacements', 'playerAds', 'adSlots'];

    function stripAdKeysFromObject(obj, depth = 0) {
      if (!obj || typeof obj !== 'object' || depth > 6) return false;
      let stripped = false;

      for (const key of AD_KEYS) {
        if (Object.prototype.hasOwnProperty.call(obj, key)) {
          const val = obj[key];
          if (Array.isArray(val) && val.length > 0) {
            obj[key] = [];
            stripped = true;
          } else if (val && typeof val === 'object') {
            delete obj[key];
            stripped = true;
          }
        }
      }

      // Prune adSlotRenderer items in browse / search / next feeds
      if (Array.isArray(obj)) {
        for (let i = obj.length - 1; i >= 0; i--) {
          const item = obj[i];
          if (item && typeof item === 'object') {
            if (
              item.adSlotRenderer ||
              item.promotedSparklesWebRenderer ||
              item.promotedVideoRenderer ||
              item.compactPromotedVideoRenderer
            ) {
              obj.splice(i, 1);
              stripped = true;
            } else if (depth < 4) {
              if (stripAdKeysFromObject(item, depth + 1)) stripped = true;
            }
          }
        }
      } else if (depth < 4) {
        for (const prop of ['playerResponse', 'contents', 'onResponseReceivedActions']) {
          if (obj[prop] && typeof obj[prop] === 'object') {
            if (stripAdKeysFromObject(obj[prop], depth + 1)) stripped = true;
          }
        }
      }

      return stripped;
    }

    // Hook JSON.parse with fast pre-check so non-ad JSON has zero overhead
    const nativeJsonParse = JSON.parse;
    JSON.parse = function adshieldJsonParse(text, reviver) {
      const parsed = nativeJsonParse.call(this, text, reviver);
      if (
        config.enabled &&
        config.blockVideoAds &&
        typeof text === 'string' &&
        (text.includes('"adPlacements"') ||
          text.includes('"playerAds"') ||
          text.includes('"adSlots"') ||
          text.includes('"adSlotRenderer"'))
      ) {
        if (stripAdKeysFromObject(parsed)) {
          reportBlocked('video', 1);
        }
      }
      return parsed;
    };

    // Hook Response.prototype.json for fetch-based YouTube SPA navigation payloads
    const nativeResponseJson = Response.prototype.json;
    Response.prototype.json = async function adshieldResponseJson() {
      const data = await nativeResponseJson.call(this);
      if (config.enabled && config.blockVideoAds && data && typeof data === 'object') {
        if (stripAdKeysFromObject(data)) {
          reportBlocked('video', 1);
        }
      }
      return data;
    };

    // Intercept initial ytInitialPlayerResponse assignment
    let initialPlayerVal = window.ytInitialPlayerResponse;
    if (initialPlayerVal && typeof initialPlayerVal === 'object') {
      if (stripAdKeysFromObject(initialPlayerVal)) {
        reportBlocked('video', 1);
      }
    } else {
      try {
        Object.defineProperty(window, 'ytInitialPlayerResponse', {
          configurable: true,
          enumerable: true,
          get() {
            return initialPlayerVal;
          },
          set(val) {
            if (config.enabled && config.blockVideoAds && val && typeof val === 'object') {
              if (stripAdKeysFromObject(val)) {
                reportBlocked('video', 1);
              }
            }
            initialPlayerVal = val;
          }
        });
      } catch {
        // Ignore if already non-configurable
      }
    }
  }
})();
