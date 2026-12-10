/**
 * AdShield Page Interceptor (MAIN world, document_start)
 * Handles JS-engine-level YouTube ad payload pruning, popup/popunder blocking,
 * click-hijack & anonymous redirect prevention, redirect-wrapper unwrapping,
 * invisible click-trap neutralization, and unwanted notification prompt suppression.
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
    blockRedirects: true,
    isYouTube
  };

  window.addEventListener('adshield:config', (event) => {
    const detail = event?.detail;
    if (!detail || typeof detail !== 'object') return;
    config.enabled = Boolean(detail.effectiveEnabled);
    config.blockVideoAds = Boolean(detail.blockVideoAds);
    config.blockPopups = Boolean(detail.blockPopups);
    config.blockRedirects =
      typeof detail.blockRedirects === 'boolean'
        ? detail.blockRedirects
        : Boolean(detail.blockPopups);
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

  // ---------------------------------------------------------------------------
  // 1. Domain, URL & Redirect-Wrapper Helpers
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
    'googlesyndication.com',
    'googleadservices.com',
    'adservice.google.com',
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

  const TWO_PART_PUBLIC_SUFFIXES = new Set([
    'co.uk',
    'org.uk',
    'ac.uk',
    'gov.uk',
    'com.au',
    'net.au',
    'org.au',
    'co.in',
    'net.in',
    'org.in',
    'co.jp',
    'ne.jp',
    'or.jp',
    'com.br',
    'com.mx',
    'co.nz',
    'co.za',
    'com.sg',
    'com.hk',
    'com.tr'
  ]);

  const AUTH_PAYMENT_HOST_HINTS = [
    'accounts.google.com',
    'login.microsoftonline.com',
    'login.live.com',
    'appleid.apple.com',
    'stripe.com',
    'paypal.com',
    'razorpay.com',
    'challenges.cloudflare.com',
    'hcaptcha.com',
    'recaptcha.net'
  ];

  const AUTH_PAYMENT_PATH_REGEX =
    /\/(oauth2?|openid|saml|sso|signin|sign-in|login|log-in|logout|auth|authorize|checkout|payment|billing|pay|verify|captcha)\b/i;

  const AUTH_PAYMENT_PARAM_NAMES = new Set([
    'redirect_uri',
    'callback',
    'callback_url',
    'return_to',
    'return_url',
    'success_url',
    'cancel_url',
    'failure_url',
    'code_challenge',
    'client_id',
    'samlrequest',
    'relaystate'
  ]);

  const AD_REDIRECT_PATH_REGEX =
    /\/(afu\.php|apu\.php|popunder|inpagepush|s2s\/|pop\.php|clk\.php|adclick)\b/i;

  const AD_QUERY_PARAM_NAMES = new Set([
    'zoneid',
    'zone_id',
    'bannerid',
    'banner_id',
    'campaignid',
    'campaign_id',
    'clickid',
    'click_id',
    'subid',
    'sub_id',
    'subid1',
    'pubid',
    'pub_id',
    'aff_id',
    'affid',
    'offer_id',
    'offerid',
    'placement_id',
    'ymid',
    'ad_id',
    'adid',
    'creative_id',
    'adurl',
    'popunder'
  ]);

  const WRAPPER_PATH_REGEX =
    /\/(redirect|redir|out|go|away|exit|click|jump|bounce|link|url|r|l\.php)(\/|$)/i;

  const WRAPPER_PARAM_NAMES = [
    'adurl',
    'redirect_url',
    'redirect',
    'redir',
    'dest',
    'destination',
    'target',
    'goto',
    'out',
    'url',
    'u',
    'link',
    'to',
    'surl',
    'href',
    'q',
    'r'
  ];

  const STRICT_WRAPPER_ONLY_PARAMS = new Set([
    'adurl',
    'redirect_url',
    'redir',
    'dest',
    'destination',
    'goto',
    'surl'
  ]);

  function normalizeHost(host) {
    return (host || '').toLowerCase().replace(/^www\./, '');
  }

  function getSiteBase(host) {
    const clean = normalizeHost(host);
    if (!clean) return '';
    const parts = clean.split('.');
    if (parts.length <= 2) return clean;
    const lastTwo = parts.slice(-2).join('.');
    if (TWO_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return lastTwo;
  }

  function isSameSite(hostA, hostB) {
    const a = normalizeHost(hostA);
    const b = normalizeHost(hostB);
    if (!a || !b) return false;
    if (a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`)) return true;
    return getSiteBase(a) === getSiteBase(b);
  }

  function safeParseUrl(rawUrl, base = location.href) {
    if (!rawUrl || typeof rawUrl !== 'string') return null;
    try {
      return new URL(rawUrl, base);
    } catch {
      return null;
    }
  }

  function isHttpUrl(parsed) {
    return Boolean(parsed && (parsed.protocol === 'http:' || parsed.protocol === 'https:'));
  }

  function matchesDomainList(host, domainList) {
    const clean = normalizeHost(host);
    if (!clean) return false;
    return domainList.some((dom) => clean === dom || clean.endsWith(`.${dom}`));
  }

  function isKnownPopupAdUrl(rawUrl) {
    const parsed = safeParseUrl(rawUrl);
    if (!parsed) return false;
    return matchesDomainList(parsed.hostname, POPUP_AD_DOMAINS);
  }

  function isAuthOrPaymentUrl(parsed) {
    if (!parsed) return false;
    if (matchesDomainList(parsed.hostname, AUTH_PAYMENT_HOST_HINTS)) return true;
    if (AUTH_PAYMENT_PATH_REGEX.test(parsed.pathname)) return true;
    for (const key of parsed.searchParams.keys()) {
      if (AUTH_PAYMENT_PARAM_NAMES.has(key.toLowerCase())) return true;
    }
    return false;
  }

  function isSuspiciousAdRedirectUrl(rawUrl) {
    const parsed = safeParseUrl(rawUrl);
    if (!isHttpUrl(parsed)) return false;
    if (isKnownPopupAdUrl(parsed.href)) return true;
    if (isSameSite(parsed.hostname, hostname)) return false;
    if (isAuthOrPaymentUrl(parsed)) return false;

    if (AD_REDIRECT_PATH_REGEX.test(parsed.pathname)) {
      return true;
    }

    let adParamCount = 0;
    for (const key of parsed.searchParams.keys()) {
      if (AD_QUERY_PARAM_NAMES.has(key.toLowerCase())) {
        adParamCount++;
        if (adParamCount >= 2) return true;
      }
    }
    return false;
  }

  function tryDecodeEmbeddedUrl(rawValue) {
    if (!rawValue || typeof rawValue !== 'string') return null;
    let candidate = rawValue.trim();
    if (!candidate) return null;

    if (!/^https?:\/\//i.test(candidate)) {
      // Check URL-safe or standard Base64-encoded http(s) URL
      const b64Prefix = candidate.slice(0, 12);
      if (b64Prefix.startsWith('aHR0cDov') || b64Prefix.startsWith('aHR0cHM6')) {
        try {
          const normalized = candidate.replace(/-/g, '+').replace(/_/g, '/');
          candidate = atob(normalized);
        } catch {
          return null;
        }
      }
    }

    if (!/^https?:\/\/[a-z0-9.-]+/i.test(candidate)) return null;
    const parsed = safeParseUrl(candidate);
    if (!isHttpUrl(parsed) || !parsed.hostname || !parsed.hostname.includes('.')) {
      return null;
    }
    return parsed;
  }

  function extractWrappedDestinationUrl(rawUrl, depth = 0) {
    if (depth > 3) return null;
    const parsed = safeParseUrl(rawUrl);
    if (!isHttpUrl(parsed)) return null;
    if (isAuthOrPaymentUrl(parsed)) return null;
    if (/\/search\b/i.test(parsed.pathname)) return null;

    const looksLikeWrapperPath =
      WRAPPER_PATH_REGEX.test(parsed.pathname) || isKnownPopupAdUrl(parsed.href);

    for (const paramName of WRAPPER_PARAM_NAMES) {
      const value = parsed.searchParams.get(paramName);
      if (!value) continue;
      if (!looksLikeWrapperPath && !STRICT_WRAPPER_ONLY_PARAMS.has(paramName)) {
        continue;
      }

      const targetParsed = tryDecodeEmbeddedUrl(value);
      if (!targetParsed) continue;
      if (targetParsed.href === parsed.href) continue;
      if (isAuthOrPaymentUrl(targetParsed)) continue;

      // Recursively unwrap nested redirect wrappers
      const nested = extractWrappedDestinationUrl(targetParsed.href, depth + 1);
      if (nested) return nested;
      if (!isKnownPopupAdUrl(targetParsed.href)) {
        return targetParsed.href;
      }
    }

    return null;
  }

  // ---------------------------------------------------------------------------
  // 2. Click-Intent Tracking & Invisible Click-Trap Overlay Neutralizer
  // ---------------------------------------------------------------------------
  const INTERACTIVE_SELECTOR =
    'a[href], button, [role="button"], [role="link"], input[type="submit"], input[type="button"], summary';

  const clickState = {
    lastGestureAt: 0,
    phase: 'idle', // 'down' | 'up' | 'click' | 'idle'
    target: null,
    anchor: null,
    intendedHref: '',
    intendedTarget: '',
    isInteractiveControl: false,
    onSuspiciousOverlay: false,
    hijackBlockedInClick: false,
    recoveredOverlayTarget: null,
    opensUsed: 0
  };

  let bypassNextNavigationUrl = '';
  let bypassNextPopupUrl = '';

  const nativeWindowOpen = window.open.bind(window);
  const nativeAnchorClick = HTMLAnchorElement.prototype.click;
  const nativeFormSubmit = HTMLFormElement.prototype.submit;

  function isRealNavigableHref(href) {
    const parsed = safeParseUrl(href);
    if (!isHttpUrl(parsed)) return false;
    // Exclude bare same-page hash-only anchor placeholders
    if (
      parsed.origin === location.origin &&
      parsed.pathname === location.pathname &&
      parsed.search === location.search &&
      parsed.hash
    ) {
      return false;
    }
    return true;
  }

  function isTransparentColor(bg) {
    return !bg || bg === 'transparent' || bg === 'rgba(0, 0, 0, 0)';
  }

  function classifyClickTrapOverlay(target) {
    if (!target || target.nodeType !== Node.ELEMENT_NODE) {
      return { suspicious: false, definiteTrap: false, element: null };
    }

    const vw = window.innerWidth || document.documentElement?.clientWidth || 1024;
    const vh = window.innerHeight || document.documentElement?.clientHeight || 768;

    let el = target;
    for (let depth = 0; el && depth < 3; depth++, el = el.parentElement) {
      const tag = el.tagName;
      if (
        tag === 'HTML' ||
        tag === 'BODY' ||
        tag === 'MAIN' ||
        tag === 'INPUT' ||
        tag === 'TEXTAREA' ||
        tag === 'SELECT' ||
        tag === 'BUTTON' ||
        tag === 'VIDEO' ||
        tag === 'AUDIO' ||
        tag === 'CANVAS' ||
        tag === 'SVG'
      ) {
        continue;
      }

      let style;
      let rect;
      try {
        style = getComputedStyle(el);
        rect = el.getBoundingClientRect();
      } catch {
        continue;
      }

      if (style.pointerEvents === 'none' || style.display === 'none') continue;
      if (style.position !== 'fixed' && style.position !== 'absolute') continue;

      const coversLargeViewport = rect.width >= vw * 0.35 && rect.height >= vh * 0.35;
      const zIndex = parseInt(style.zIndex, 10);
      const hasHighZ = Number.isFinite(zIndex) && zIndex >= 50;
      const coversSignificantArea = rect.width >= 260 && rect.height >= 160 && hasHighZ;

      if (!coversLargeViewport && !coversSignificantArea) continue;

      const opacity = parseFloat(style.opacity);
      const isInvisibleOpacity = Number.isFinite(opacity) && opacity <= 0.05;
      const textLen = (el.innerText || '').trim().length;
      const hasMediaOrInputs = Boolean(
        el.querySelector('img, svg, video, canvas, input, button, textarea, select')
      );
      const isVisuallyEmptyTransparent =
        isTransparentColor(style.backgroundColor) &&
        style.backgroundImage === 'none' &&
        textLen === 0 &&
        !hasMediaOrInputs;

      if (!isInvisibleOpacity && !isVisuallyEmptyTransparent) continue;

      if (tag === 'A') {
        const href = el.getAttribute('href') || '';
        const parsed = safeParseUrl(href);
        const isThirdPartyAnchor = isHttpUrl(parsed) && !isSameSite(parsed.hostname, hostname);
        const isSuspiciousAnchor =
          isThirdPartyAnchor ||
          el.target === '_blank' ||
          isSuspiciousAdRedirectUrl(href) ||
          !href ||
          href === '#';
        if (isSuspiciousAnchor) {
          return { suspicious: true, definiteTrap: true, element: el };
        }
      }

      if (isInvisibleOpacity && (coversLargeViewport || (Number.isFinite(zIndex) && zIndex >= 999))) {
        return { suspicious: true, definiteTrap: true, element: el };
      }

      if (isVisuallyEmptyTransparent && coversLargeViewport) {
        return { suspicious: true, definiteTrap: false, element: el };
      }
    }

    return { suspicious: false, definiteTrap: false, element: null };
  }

  function neutralizeOverlayElement(el) {
    if (!el || el.nodeType !== Node.ELEMENT_NODE) return;
    try {
      el.style.setProperty('pointer-events', 'none', 'important');
      el.style.setProperty('display', 'none', 'important');
      el.setAttribute('data-adshield-hidden', 'true');
    } catch {
      // Ignore style lock errors
    }
  }

  function performRecoveryNavigation(url, targetBlank = false) {
    if (!isRealNavigableHref(url)) return;
    if (targetBlank) {
      bypassNextPopupUrl = url;
      nativeWindowOpen(url, '_blank', 'noopener');
      return;
    }
    bypassNextNavigationUrl = url;
    try {
      location.assign(url);
    } catch {
      // Ignore navigation errors
    }
  }

  function handlePointerDownIntent(event) {
    if (!event || !event.isTrusted) return;
    const now = Date.now();
    // pointerdown/touchstart starts a new physical press; avoid resetting state on immediate mousedown
    const isFollowupMousedown =
      event.type === 'mousedown' && now - clickState.lastGestureAt < 120 && clickState.phase === 'down';

    clickState.lastGestureAt = now;
    clickState.phase = 'down';
    if (!isFollowupMousedown) {
      clickState.opensUsed = 0;
      clickState.hijackBlockedInClick = false;
      clickState.recoveredOverlayTarget = null;
      clickState.onSuspiciousOverlay = false;
    }

    let resolvedTarget = event.target instanceof Element ? event.target : null;

    if (config.enabled && (config.blockPopups || config.blockRedirects) && resolvedTarget) {
      const trap = classifyClickTrapOverlay(resolvedTarget);
      if (trap.suspicious) {
        clickState.onSuspiciousOverlay = true;
      }
      if (trap.definiteTrap && trap.element) {
        neutralizeOverlayElement(trap.element);
        reportBlocked('popup', 1);
        clickState.hijackBlockedInClick = true;
        if (typeof event.clientX === 'number' && typeof event.clientY === 'number') {
          const under = document.elementFromPoint(event.clientX, event.clientY);
          if (under instanceof Element && under !== trap.element) {
            resolvedTarget = under;
            clickState.recoveredOverlayTarget = under;
          }
        }
      }
    }

    clickState.target = resolvedTarget;
    const anchor = resolvedTarget ? resolvedTarget.closest('a[href]') : null;
    clickState.anchor = anchor;
    clickState.isInteractiveControl = Boolean(
      resolvedTarget && resolvedTarget.closest(INTERACTIVE_SELECTOR)
    );

    if (anchor) {
      const rawHref = anchor.href || '';
      if (config.enabled && config.blockRedirects) {
        const unwrapped = extractWrappedDestinationUrl(rawHref);
        if (unwrapped && unwrapped !== rawHref) {
          anchor.href = unwrapped;
          reportBlocked('popup', 1);
        }
      }
      clickState.intendedHref = anchor.href || '';
      clickState.intendedTarget = (anchor.getAttribute('target') || '').toLowerCase();
      anchor.__adshieldSnapHref = clickState.intendedHref;
      anchor.__adshieldSnapAt = now;
    } else {
      clickState.intendedHref = '';
      clickState.intendedTarget = '';
    }
  }

  function handlePointerUpIntent(event) {
    if (!event || !event.isTrusted) return;
    clickState.lastGestureAt = Date.now();
    if (clickState.phase === 'down') {
      clickState.phase = 'up';
    }
  }

  function handleKeyDownIntent(event) {
    if (!event || !event.isTrusted) return;
    clickState.lastGestureAt = Date.now();
    clickState.phase = 'click';
    clickState.opensUsed = 0;
    clickState.hijackBlockedInClick = false;
    const el = event.target instanceof Element ? event.target : document.activeElement;
    clickState.target = el instanceof Element ? el : null;
    clickState.anchor = clickState.target ? clickState.target.closest('a[href]') : null;
    clickState.intendedHref = clickState.anchor ? clickState.anchor.href || '' : '';
    clickState.intendedTarget = clickState.anchor
      ? (clickState.anchor.getAttribute('target') || '').toLowerCase()
      : '';
    clickState.isInteractiveControl = Boolean(
      clickState.target && clickState.target.closest(INTERACTIVE_SELECTOR)
    );
    clickState.onSuspiciousOverlay = false;
  }

  function handleClickIntent(event) {
    if (!event) return;

    // Guard against synthetic MouseEvent('click') dispatched on hijacking <a> tags
    if (!event.isTrusted) {
      if (config.enabled && (config.blockPopups || config.blockRedirects)) {
        const target = event.target instanceof Element ? event.target : null;
        const anchor = target ? target.closest('a[href]') : null;
        if (anchor && !anchor.hasAttribute('download')) {
          const href = anchor.href || '';
          const parsed = safeParseUrl(href);
          if (isHttpUrl(parsed)) {
            const isRecentIntentMatch =
              Date.now() - clickState.lastGestureAt <= 1500 &&
              clickState.intendedHref &&
              isSameSite(parsed.hostname, safeParseUrl(clickState.intendedHref)?.hostname);

            if (
              isSuspiciousAdRedirectUrl(href) ||
              (!isSameSite(parsed.hostname, hostname) &&
                !isRecentIntentMatch &&
                !isAuthOrPaymentUrl(parsed))
            ) {
              event.preventDefault();
              event.stopImmediatePropagation();
              reportBlocked('popup', 1);
              return;
            }
          }
        }
      }
      return;
    }

    const now = Date.now();
    clickState.lastGestureAt = now;
    clickState.phase = 'click';

    const target = event.target instanceof Element ? event.target : null;
    const recoveredUnder = clickState.recoveredOverlayTarget;
    clickState.recoveredOverlayTarget = null;

    if (config.enabled && (config.blockPopups || config.blockRedirects) && target) {
      const trap = classifyClickTrapOverlay(target);
      if (trap.definiteTrap && trap.element) {
        neutralizeOverlayElement(trap.element);
        event.preventDefault();
        event.stopImmediatePropagation();
        reportBlocked('popup', 1);
        if (typeof event.clientX === 'number' && typeof event.clientY === 'number') {
          const under = document.elementFromPoint(event.clientX, event.clientY);
          if (under instanceof Element && under !== trap.element) {
            const underAnchor = under.closest('a[href]');
            if (underAnchor && isRealNavigableHref(underAnchor.href)) {
              performRecoveryNavigation(
                underAnchor.href,
                (underAnchor.getAttribute('target') || '').toLowerCase() === '_blank'
              );
            } else if (typeof under.click === 'function') {
              under.click();
            }
          }
        }
        return;
      }
      if (trap.suspicious) {
        clickState.onSuspiciousOverlay = true;
      }
    }

    // If pointerdown hid an overlay and click fell back to an ancestor instead of the underlying control
    if (
      recoveredUnder &&
      recoveredUnder.isConnected &&
      target &&
      target !== recoveredUnder &&
      !recoveredUnder.contains(target) &&
      !target.closest(INTERACTIVE_SELECTOR)
    ) {
      const underInteractive = recoveredUnder.closest(INTERACTIVE_SELECTOR);
      if (underInteractive) {
        event.preventDefault();
        event.stopImmediatePropagation();
        const underAnchor = recoveredUnder.closest('a[href]');
        if (underAnchor && isRealNavigableHref(underAnchor.href)) {
          performRecoveryNavigation(
            underAnchor.href,
            (underAnchor.getAttribute('target') || '').toLowerCase() === '_blank'
          );
        } else if (typeof underInteractive.click === 'function') {
          underInteractive.click();
        }
        return;
      }
    }

    const anchor = target ? target.closest('a[href]') : null;
    if (anchor) {
      // Restore original href if a mousedown/pointerdown script swapped it to a third-party/ad URL
      if (
        config.enabled &&
        config.blockRedirects &&
        anchor.__adshieldSnapHref &&
        now - (anchor.__adshieldSnapAt || 0) <= 2000 &&
        anchor.href !== anchor.__adshieldSnapHref
      ) {
        const snapParsed = safeParseUrl(anchor.__adshieldSnapHref);
        const curParsed = safeParseUrl(anchor.href);
        if (
          isHttpUrl(snapParsed) &&
          (!isHttpUrl(curParsed) ||
            !isSameSite(curParsed.hostname, snapParsed.hostname) ||
            isSuspiciousAdRedirectUrl(anchor.href))
        ) {
          anchor.href = anchor.__adshieldSnapHref;
          reportBlocked('popup', 1);
          clickState.hijackBlockedInClick = true;
        }
      }

      if (config.enabled && config.blockRedirects) {
        const unwrapped = extractWrappedDestinationUrl(anchor.href);
        if (unwrapped && unwrapped !== anchor.href) {
          anchor.href = unwrapped;
          reportBlocked('popup', 1);
        }
      }

      clickState.anchor = anchor;
      clickState.intendedHref = anchor.href || '';
      clickState.intendedTarget = (anchor.getAttribute('target') || '').toLowerCase();
      clickState.isInteractiveControl = true;

      // If an ad script suppresses the anchor's default click AND we blocked a hijack during this click,
      // recover by navigating directly to the anchor's real destination.
      const savedHref = clickState.intendedHref;
      const savedTarget = clickState.intendedTarget;
      const startPageHref = location.href;
      if (config.enabled && config.blockRedirects && isRealNavigableHref(savedHref)) {
        setTimeout(() => {
          if (
            clickState.hijackBlockedInClick &&
            event.defaultPrevented &&
            location.href === startPageHref &&
            !anchor.hasAttribute('download')
          ) {
            performRecoveryNavigation(savedHref, savedTarget === '_blank');
          }
        }, 25);
      }
    } else if (!clickState.anchor || now - (clickState.anchor.__adshieldSnapAt || 0) > 400) {
      clickState.anchor = null;
      clickState.intendedHref = '';
      clickState.intendedTarget = '';
      clickState.isInteractiveControl = Boolean(target && target.closest(INTERACTIVE_SELECTOR));
    }
  }

  window.addEventListener('pointerdown', handlePointerDownIntent, { capture: true });
  window.addEventListener('mousedown', handlePointerDownIntent, { capture: true });
  window.addEventListener('touchstart', handlePointerDownIntent, { capture: true });
  window.addEventListener('pointerup', handlePointerUpIntent, { capture: true, passive: true });
  window.addEventListener('mouseup', handlePointerUpIntent, { capture: true, passive: true });
  window.addEventListener('touchend', handlePointerUpIntent, { capture: true, passive: true });
  window.addEventListener('keydown', handleKeyDownIntent, { capture: true, passive: true });
  window.addEventListener('click', handleClickIntent, { capture: true });

  // ---------------------------------------------------------------------------
  // 3. Pop-up, Pop-under, Click-Hijack & Notification Prompt Protection
  // ---------------------------------------------------------------------------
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

  function shouldBlockPopupOrRedirectOpen(rawUrl) {
    const urlStr = rawUrl ? String(rawUrl) : '';
    if (bypassNextPopupUrl && urlStr === bypassNextPopupUrl) {
      bypassNextPopupUrl = '';
      return { block: false, url: urlStr };
    }

    const parsed = safeParseUrl(urlStr);
    if (parsed && isAuthOrPaymentUrl(parsed)) {
      return { block: false, url: urlStr };
    }

    if (isSuspiciousAdRedirectUrl(urlStr)) {
      return { block: true, url: urlStr };
    }

    const timeSinceGesture = Date.now() - clickState.lastGestureAt;
    const hasRecentGesture = timeSinceGesture <= 1500;
    const isBlank = !urlStr || urlStr === 'about:blank' || urlStr.startsWith('javascript:');
    const isThirdParty = isBlank || (isHttpUrl(parsed) && !isSameSite(parsed.hostname, hostname));

    if (!hasRecentGesture && isThirdParty) {
      return { block: true, url: urlStr };
    }

    if (config.blockRedirects && hasRecentGesture && isThirdParty) {
      // Pre-click popunder triggered during mousedown/pointerdown/mouseup before click
      if (clickState.phase === 'down' || clickState.phase === 'up') {
        return { block: true, url: urlStr };
      }

      if (clickState.onSuspiciousOverlay) {
        return { block: true, url: urlStr };
      }

      // Clicking a real <a href="A"> must not pop open unrelated third-party domain B
      if (isRealNavigableHref(clickState.intendedHref)) {
        const intendedParsed = safeParseUrl(clickState.intendedHref);
        if (!parsed || !intendedParsed || !isSameSite(parsed.hostname, intendedParsed.hostname)) {
          return { block: true, url: urlStr };
        }
      } else if (!clickState.isInteractiveControl) {
        // Clicking background / video / empty div must not open third-party tabs
        return { block: true, url: urlStr };
      }

      // Never allow multiple third-party popups from one click
      if (clickState.opensUsed >= 1) {
        return { block: true, url: urlStr };
      }
    }

    const unwrapped = config.blockRedirects ? extractWrappedDestinationUrl(urlStr) : null;
    if (unwrapped) {
      reportBlocked('popup', 1);
      return { block: false, url: unwrapped };
    }

    return { block: false, url: urlStr };
  }

  window.open = function adshieldWindowOpen(url, target, features) {
    let finalUrl = url;

    if (config.enabled && (config.blockPopups || config.blockRedirects)) {
      const decision = shouldBlockPopupOrRedirectOpen(url);
      if (decision.block) {
        clickState.hijackBlockedInClick = true;
        reportBlocked('popup', 1);
        return createDummyWindow();
      }
      finalUrl = decision.url;
      clickState.opensUsed++;
    }

    const opened = nativeWindowOpen(finalUrl, target, features);
    // Guard against pop-under focus theft
    if (opened && config.enabled && config.blockPopups) {
      try {
        opened.blur = function () {
          reportBlocked('popup', 1);
        };
      } catch {
        // Cross-origin access may throw, which is expected
      }
    }
    return opened;
  };

  HTMLAnchorElement.prototype.click = function adshieldAnchorClick() {
    if (config.enabled && (config.blockPopups || config.blockRedirects)) {
      const href = this.href || '';
      if (!this.hasAttribute('download')) {
        const parsed = safeParseUrl(href);
        if (isHttpUrl(parsed) && !isAuthOrPaymentUrl(parsed)) {
          if (isSuspiciousAdRedirectUrl(href)) {
            clickState.hijackBlockedInClick = true;
            reportBlocked('popup', 1);
            return;
          }

          let isHiddenOrDetached = !this.isConnected;
          if (!isHiddenOrDetached) {
            try {
              const st = getComputedStyle(this);
              isHiddenOrDetached =
                st.display === 'none' ||
                st.visibility === 'hidden' ||
                parseFloat(st.opacity) <= 0.05;
            } catch {
              // Ignore style errors
            }
          }

          if (
            config.blockRedirects &&
            isHiddenOrDetached &&
            !isSameSite(parsed.hostname, hostname)
          ) {
            const intendedParsed = safeParseUrl(clickState.intendedHref);
            const matchesIntent =
              Date.now() - clickState.lastGestureAt <= 1500 &&
              intendedParsed &&
              isSameSite(parsed.hostname, intendedParsed.hostname);

            if (!matchesIntent) {
              clickState.hijackBlockedInClick = true;
              reportBlocked('popup', 1);
              return;
            }
          }

          if (config.blockRedirects) {
            const unwrapped = extractWrappedDestinationUrl(href);
            if (unwrapped && unwrapped !== href) {
              this.href = unwrapped;
              reportBlocked('popup', 1);
            }
          }
        }
      }
    }
    return nativeAnchorClick.call(this);
  };

  HTMLFormElement.prototype.submit = function adshieldFormSubmit() {
    if (config.enabled && (config.blockPopups || config.blockRedirects)) {
      const action = this.getAttribute('action') || '';
      const targetAttr = (this.getAttribute('target') || '').toLowerCase();
      const parsed = safeParseUrl(action);
      if (isHttpUrl(parsed) && !isAuthOrPaymentUrl(parsed)) {
        if (
          isSuspiciousAdRedirectUrl(action) ||
          (config.blockRedirects &&
            !this.isConnected &&
            targetAttr === '_blank' &&
            !isSameSite(parsed.hostname, hostname))
        ) {
          clickState.hijackBlockedInClick = true;
          reportBlocked('popup', 1);
          return;
        }
      }
    }
    return nativeFormSubmit.call(this);
  };

  // Intercept current-tab redirects (location.href, location.assign, location.replace)
  if (typeof window.navigation !== 'undefined' && window.navigation?.addEventListener) {
    window.navigation.addEventListener('navigate', (event) => {
      if (!config.enabled || (!config.blockRedirects && !config.blockPopups)) return;
      if (!event.cancelable || event.hashChange || event.downloadRequest) return;
      if (event.navigationType !== 'push' && event.navigationType !== 'replace') return;

      const destUrl = event.destination?.url;
      if (!destUrl) return;
      if (bypassNextNavigationUrl && destUrl === bypassNextNavigationUrl) {
        bypassNextNavigationUrl = '';
        return;
      }

      const destParsed = safeParseUrl(destUrl);
      if (!isHttpUrl(destParsed)) return;
      if (isAuthOrPaymentUrl(destParsed)) return;

      // 1. Unwrap intermediate bounce/redirect wrapper URLs directly to main destination
      if (config.blockRedirects) {
        const unwrapped = extractWrappedDestinationUrl(destUrl);
        if (unwrapped && unwrapped !== destUrl) {
          event.preventDefault();
          reportBlocked('popup', 1);
          setTimeout(() => performRecoveryNavigation(unwrapped, false), 0);
          return;
        }
      }

      // 2. Block known popup/ad-redirect URLs
      if (isSuspiciousAdRedirectUrl(destUrl)) {
        event.preventDefault();
        clickState.hijackBlockedInClick = true;
        reportBlocked('popup', 1);

        if (
          config.blockRedirects &&
          Date.now() - clickState.lastGestureAt <= 1500 &&
          isRealNavigableHref(clickState.intendedHref)
        ) {
          const intendedParsed = safeParseUrl(clickState.intendedHref);
          if (intendedParsed && !isSameSite(destParsed.hostname, intendedParsed.hostname)) {
            const recoverTo = clickState.intendedHref;
            setTimeout(() => performRecoveryNavigation(recoverTo, false), 0);
          }
        }
        return;
      }

      if (!config.blockRedirects) return;

      // 3. Click-intent mismatch & non-interactive surface redirect guard
      const timeSinceGesture = Date.now() - clickState.lastGestureAt;
      if (timeSinceGesture <= 1500 && !isSameSite(destParsed.hostname, hostname)) {
        if (isRealNavigableHref(clickState.intendedHref)) {
          const intendedParsed = safeParseUrl(clickState.intendedHref);
          if (intendedParsed && !isSameSite(destParsed.hostname, intendedParsed.hostname)) {
            event.preventDefault();
            clickState.hijackBlockedInClick = true;
            reportBlocked('popup', 1);
            const recoverTo = clickState.intendedHref;
            setTimeout(() => performRecoveryNavigation(recoverTo, false), 0);
            return;
          }
        } else if (
          clickState.phase === 'down' ||
          clickState.phase === 'up' ||
          clickState.onSuspiciousOverlay ||
          !clickState.isInteractiveControl
        ) {
          event.preventDefault();
          clickState.hijackBlockedInClick = true;
          reportBlocked('popup', 1);
        }
      }
    });
  }

  if (typeof Notification !== 'undefined' && typeof Notification.requestPermission === 'function') {
    const nativeRequestPermission = Notification.requestPermission.bind(Notification);
    Notification.requestPermission = function adshieldNotificationPermission(callback) {
      if (config.enabled && config.blockPopups) {
        const hasRecentGesture = Date.now() - clickState.lastGestureAt <= 1500;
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
  // 4. YouTube Player & Feed Ad Payload Stripping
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
