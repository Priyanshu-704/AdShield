/**
 * AdShield Generic Website & Social Media Ad Blocker
 * Handles Instagram, Facebook, X (Twitter), Twitch, news, streaming, shopping,
 * and general websites using a throttled MutationObserver and WeakSet tracking.
 */
(() => {
  const HOST = (location.hostname || '').toLowerCase();

  const BANNER_SELECTORS = [
    'ins.adsbygoogle',
    '[id^="div-gpt-ad"]',
    '[id^="google_ads_iframe"]',
    '[data-google-query-id]',
    '[data-ad-slot]',
    '[data-adunit]',
    '[data-ad-unit]',
    'amp-ad',
    'amp-sticky-ad',
    'iframe[src*="doubleclick.net"]',
    'iframe[src*="googlesyndication.com"]',
    'iframe[src*="adnxs.com"]',
    'iframe[src*="criteo."]',
    'iframe[src*="amazon-adsystem.com"]'
  ];

  const SPONSORED_WIDGET_SELECTORS = [
    '.OUTBRAIN',
    '.taboola-widget',
    '[id^="taboola-"]',
    '[data-widget-id^="OUTBRAIN"]',
    'amp-embed[type="taboola"]',
    'amp-embed[type="outbrain"]',
    '[aria-label="Advertisement"]',
    '[aria-label="Sponsored"]'
  ];

  const AD_VIDEO_URL_PATTERNS = [
    'doubleclick.net',
    'googlesyndication.com',
    'imasdk.googleapis.com',
    'teads.tv',
    'innovid.com',
    'springserve.com',
    'spotxchange.com'
  ];

  const AD_OVERLAY_URL_PATTERNS = [
    'doubleclick.net',
    'googlesyndication.com',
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
    'taboola.com',
    'outbrain.com',
    'evadav.com',
    'galaksion.com',
    'admaven.com',
    'ad-maven.com'
  ];

  function matchesHost(domain) {
    return HOST === domain || HOST.endsWith(`.${domain}`);
  }

  class GenericAdBlocker {
    constructor(onBlocked) {
      this.onBlocked = onBlocked;
      this.config = null;
      this.observer = null;
      this.pendingNodes = new Set();
      this.rafScheduled = false;
      this.rafId = null;
      this.stopped = false;
      this.processed = new WeakSet();
      this.twitchSavedMute = null;
      this.twitchAdActive = false;
      this.twitchTimer = null;
    }

    start(config) {
      this.config = config;

      if (!config.effectiveEnabled) {
        this.stop();
        return;
      }
      this.stopped = false;

      this.scanSubtree(document.documentElement);
      this.startObserver();

      if (matchesHost('twitch.tv')) {
        this.startTwitchWatcher();
      }
    }

    updateConfig(config) {
      this.config = config;

      if (!config.effectiveEnabled) {
        this.stop();
        this.unhideAll();
        return;
      }

      this.stopped = false;
      this.processed = new WeakSet();
      this.scanSubtree(document.documentElement);
      this.startObserver();

      if (matchesHost('twitch.tv')) {
        this.startTwitchWatcher();
      }
    }

    stop() {
      this.stopped = true;
      if (this.rafId !== null) {
        cancelAnimationFrame(this.rafId);
        this.rafId = null;
      }
      if (this.observer) {
        this.observer.disconnect();
        this.observer = null;
      }
      if (this.twitchTimer) {
        clearInterval(this.twitchTimer);
        this.twitchTimer = null;
      }
      this.pendingNodes.clear();
      this.rafScheduled = false;
    }

    unhideAll() {
      const hidden = document.querySelectorAll('[data-adshield-hidden="true"]');
      for (const el of hidden) {
        el.removeAttribute('data-adshield-hidden');
      }
    }

    startObserver() {
      if (this.observer) return;
      const root = document.documentElement;
      if (!root) return;

      this.observer = new MutationObserver((mutations) => {
        if (this.stopped || !this.config?.effectiveEnabled) return;
        for (const mutation of mutations) {
          if (mutation.type !== 'childList') continue;
          for (const node of mutation.addedNodes) {
            if (node.nodeType === Node.ELEMENT_NODE) {
              this.pendingNodes.add(node);
            }
          }
        }
        if (this.pendingNodes.size > 0 && !this.rafScheduled) {
          this.rafScheduled = true;
          this.rafId = requestAnimationFrame(() => this.flushPendingNodes());
        }
      });

      this.observer.observe(root, { childList: true, subtree: true });
    }

    flushPendingNodes() {
      this.rafScheduled = false;
      this.rafId = null;
      if (this.stopped || !this.config?.effectiveEnabled) {
        this.pendingNodes.clear();
        return;
      }
      const batch = Array.from(this.pendingNodes);
      this.pendingNodes.clear();

      for (const node of batch) {
        if (node.isConnected) {
          this.scanSubtree(node);
        }
      }
    }

    hideElement(el, category) {
      if (!el || this.processed.has(el)) return false;
      // Never hide core document wrappers
      const tag = el.tagName;
      if (tag === 'HTML' || tag === 'BODY' || tag === 'MAIN' || tag === 'HEAD') {
        return false;
      }
      if (el.getAttribute('data-adshield-hidden') === 'true') {
        this.processed.add(el);
        return false;
      }
      this.processed.add(el);
      el.setAttribute('data-adshield-hidden', 'true');
      this.onBlocked(category, 1);
      return true;
    }

    scanSubtree(root) {
      if (!root || !this.config?.effectiveEnabled) return;

      const { blockBanners, blockSponsored, blockVideoAds, blockPopups, blockRedirects } =
        this.config.settings;

      // 1. Standard banner selectors
      if (blockBanners) {
        this.matchAndHide(root, BANNER_SELECTORS.join(','), 'banner');
      }

      // 2. Sponsored widgets
      if (blockSponsored) {
        this.matchAndHide(root, SPONSORED_WIDGET_SELECTORS.join(','), 'sponsored');
      }

      // 3. Autoplay ad videos
      if (blockVideoAds) {
        const videos =
          root.tagName === 'VIDEO' ? [root] : root.querySelectorAll?.('video') || [];
        for (const vid of videos) {
          if (this.processed.has(vid)) continue;
          const src = (vid.currentSrc || vid.src || '').toLowerCase();
          const isAdSrc = AD_VIDEO_URL_PATTERNS.some((p) => src.includes(p));
          if (isAdSrc) {
            this.processed.add(vid);
            try {
              vid.muted = true;
              vid.pause();
            } catch {
              // Ignore media restrictions
            }
            this.hideElement(vid, 'video');
          }
        }
      }

      // 4. Platform-specific smart detection
      if (blockSponsored) {
        if (matchesHost('instagram.com')) {
          this.scanInstagram(root);
        } else if (matchesHost('facebook.com')) {
          this.scanFacebook(root);
        } else if (matchesHost('x.com') || matchesHost('twitter.com')) {
          this.scanTwitter(root);
        }
      }

      if (blockBanners && matchesHost('twitch.tv')) {
        this.matchAndHide(
          root,
          '.stream-display-ad, [data-test-selector="ad-banner"], [data-a-target="stream-display-ad"]',
          'banner'
        );
      }

      // 5. Intrusive high z-index ad overlays & click-trap redirectors
      if (blockPopups) {
        this.scanIntrusiveOverlays(root);
      }
      if (blockPopups || blockRedirects) {
        this.scanClickTrapsAndMetaRedirects(root);
      }
    }

    matchAndHide(root, selector, category) {
      if (!selector) return;
      try {
        if (root.matches && root.matches(selector)) {
          this.hideElement(root, category);
        }
        const matches = root.querySelectorAll ? root.querySelectorAll(selector) : [];
        for (const el of matches) {
          this.hideElement(el, category);
        }
      } catch {
        // Ignore malformed selector edge cases
      }
    }

    scanInstagram(root) {
      const articles =
        root.tagName === 'ARTICLE'
          ? [root]
          : Array.from(root.querySelectorAll?.('article') || []);

      for (const article of articles) {
        if (this.processed.has(article)) continue;
        const labels = article.querySelectorAll('span, a, div');
        for (const label of labels) {
          if (label.childElementCount > 0) continue;
          const text = (label.textContent || '').trim();
          if (text === 'Sponsored') {
            this.hideElement(article, 'sponsored');
            break;
          }
        }
      }
    }

    scanFacebook(root) {
      const units = [];
      if (
        root.matches &&
        (root.matches('[role="article"]') ||
          root.matches('[data-pagelet^="FeedUnit"]') ||
          root.matches('article[data-ft]') ||
          root.matches('[data-tracking-duration-id]'))
      ) {
        units.push(root);
      }
      if (root.querySelectorAll) {
        units.push(
          ...root.querySelectorAll(
            '[role="article"], [data-pagelet^="FeedUnit"], article[data-ft], [data-tracking-duration-id]'
          )
        );
      }

      for (const unit of units) {
        if (this.processed.has(unit)) continue;
        if (unit.querySelector('[aria-label="Sponsored"]')) {
          this.hideElement(unit, 'sponsored');
          continue;
        }
        // Check compact header links/spans that read exactly "Sponsored"
        const headerLinks = unit.querySelectorAll('a[role="link"] span, a[aria-label] span');
        for (const span of headerLinks) {
          const text = (span.textContent || '').trim();
          if (text === 'Sponsored') {
            this.hideElement(unit, 'sponsored');
            break;
          }
        }
      }
    }

    scanTwitter(root) {
      const cells = [];
      if (
        root.matches &&
        (root.matches('[data-testid="cellInnerDiv"]') || root.matches('[data-testid="trend"]'))
      ) {
        cells.push(root);
      }
      if (root.querySelectorAll) {
        cells.push(
          ...root.querySelectorAll('[data-testid="cellInnerDiv"], [data-testid="trend"]')
        );
      }

      for (const cell of cells) {
        if (this.processed.has(cell)) continue;
        // Skip tweet main text ([data-testid="tweetText"]) to avoid hiding tweets about ads
        const spans = cell.querySelectorAll('span');
        for (const span of spans) {
          if (span.childElementCount > 0 || span.closest('[data-testid="tweetText"]')) {
            continue;
          }
          const txt = (span.textContent || '').trim();
          if (txt === 'Ad' || txt === 'Promoted' || txt.startsWith('Promoted by ')) {
            this.hideElement(cell, 'sponsored');
            break;
          }
        }
      }
    }

    scanIntrusiveOverlays(root) {
      // Only inspect direct suspicious fixed elements or iframes inside high-z overlays
      const iframes =
        root.tagName === 'IFRAME'
          ? [root]
          : Array.from(root.querySelectorAll?.('iframe') || []);

      for (const iframe of iframes) {
        const src = (iframe.src || '').toLowerCase();
        if (!AD_OVERLAY_URL_PATTERNS.some((p) => src.includes(p))) continue;

        let ancestor = iframe.parentElement;
        let steps = 0;
        while (ancestor && ancestor !== document.body && steps < 4) {
          const style = getComputedStyle(ancestor);
          const z = parseInt(style.zIndex, 10);
          if (style.position === 'fixed' && Number.isFinite(z) && z >= 999) {
            if (!ancestor.querySelector('main, article')) {
              this.hideElement(ancestor, 'popup');
              break;
            }
          }
          ancestor = ancestor.parentElement;
          steps++;
        }
      }
    }

    scanClickTrapsAndMetaRedirects(root) {
      // Remove third-party meta-refresh ad redirects
      const metas =
        root.tagName === 'META'
          ? [root]
          : Array.from(root.querySelectorAll?.('meta[http-equiv]') || []);
      for (const meta of metas) {
        if (this.processed.has(meta)) continue;
        const equiv = (meta.getAttribute('http-equiv') || '').trim().toLowerCase();
        if (equiv !== 'refresh') continue;
        const content = meta.getAttribute('content') || '';
        const match = content.match(/url\s*=\s*['"]?([^'";\s]+)/i);
        if (!match?.[1]) continue;
        try {
          const targetUrl = new URL(match[1], location.href);
          const targetLower = targetUrl.href.toLowerCase();
          const isAuthOrPayment =
            /\/(oauth|openid|saml|sso|login|signin|auth|checkout|payment|billing|verify|captcha)\b/i.test(
              targetUrl.pathname
            ) || targetLower.includes('redirect_uri=');
          if (
            !isAuthOrPayment &&
            (targetUrl.protocol === 'http:' || targetUrl.protocol === 'https:') &&
            targetUrl.hostname.toLowerCase() !== HOST &&
            !targetUrl.hostname.toLowerCase().endsWith(`.${HOST}`)
          ) {
            this.processed.add(meta);
            meta.remove();
            this.onBlocked('popup', 1);
          }
        } catch {
          // Ignore malformed meta refresh URLs
        }
      }

      // Neutralize invisible full-screen or oversized empty click-trap <a> overlays
      const anchors =
        root.tagName === 'A' ? [root] : Array.from(root.querySelectorAll?.('a') || []);
      const vw = window.innerWidth || document.documentElement?.clientWidth || 1024;
      const vh = window.innerHeight || document.documentElement?.clientHeight || 768;

      for (const anchor of anchors) {
        if (this.processed.has(anchor)) continue;
        const textLen = (anchor.textContent || '').trim().length;
        if (textLen > 0 || anchor.querySelector('img, svg, video, canvas, button')) continue;

        let style;
        let rect;
        try {
          style = getComputedStyle(anchor);
          rect = anchor.getBoundingClientRect();
        } catch {
          continue;
        }

        if (style.display === 'none' || style.pointerEvents === 'none') continue;
        if (style.position !== 'fixed' && style.position !== 'absolute') continue;

        const z = parseInt(style.zIndex, 10);
        const coversViewport = rect.width >= vw * 0.4 && rect.height >= vh * 0.4;
        const isHighZOverlay = Number.isFinite(z) && z >= 100 && rect.width >= 260 && rect.height >= 160;
        if (!coversViewport && !isHighZOverlay) continue;

        const opacity = parseFloat(style.opacity);
        const transparentBg =
          !style.backgroundColor ||
          style.backgroundColor === 'transparent' ||
          style.backgroundColor === 'rgba(0, 0, 0, 0)';
        if ((Number.isFinite(opacity) && opacity <= 0.05) || (transparentBg && style.backgroundImage === 'none')) {
          const href = anchor.getAttribute('href') || '';
          let isExternal = !href || href === '#' || anchor.target === '_blank';
          if (!isExternal) {
            try {
              const targetHost = new URL(href, location.href).hostname.toLowerCase();
              isExternal = targetHost !== HOST && !targetHost.endsWith(`.${HOST}`);
            } catch {
              isExternal = true;
            }
          }
          if (isExternal) {
            this.hideElement(anchor, 'popup');
          }
        }
      }
    }

    startTwitchWatcher() {
      if (this.twitchTimer) return;
      this.twitchTimer = setInterval(() => {
        if (this.stopped || !this.config?.effectiveEnabled || !this.config.settings.blockVideoAds) return;
        const adCountdown = document.querySelector(
          '[data-a-target="video-ad-countdown"], [data-a-target="video-ad-label"]'
        );
        const video = document.querySelector('video');
        if (!video) return;

        if (adCountdown) {
          if (!this.twitchAdActive) {
            this.twitchAdActive = true;
            this.twitchSavedMute = video.muted;
            video.muted = true;
            this.onBlocked('video', 1);
          }
        } else if (this.twitchAdActive) {
          this.twitchAdActive = false;
          if (this.twitchSavedMute !== null) {
            video.muted = this.twitchSavedMute;
            this.twitchSavedMute = null;
          }
        }
      }, 600);
    }
  }

  window.AdShieldGeneric = GenericAdBlocker;
})();
