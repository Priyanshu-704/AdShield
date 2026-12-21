/**
 * AdShield YouTube Ad Blocker
 * Blocks/skips pre-roll & mid-roll video ads, hides banner/promoted/sponsored cards,
 * skips Shorts ad reels, and handles YouTube SPA navigation without breaking playback.
 */
(() => {
  const HOST = (location.hostname || '').toLowerCase();
  const IS_YOUTUBE =
    HOST === 'youtube.com' || HOST.endsWith('.youtube.com') || HOST === 'youtu.be';

  if (!IS_YOUTUBE) {
    window.AdShieldYouTube = null;
    return;
  }

  const YOUTUBE_BANNER_SELECTORS = [
    '#masthead-ad',
    '#player-ads',
    'ytd-banner-promo-renderer',
    'ytd-video-masthead-ad-v3-renderer',
    'ytd-statement-banner-renderer',
    'ytd-companion-slot-renderer',
    '.ytd-mealbar-promo-renderer',
    '.ytp-ad-overlay-container',
    '.ytp-ad-text-overlay',
    '.ytp-ad-image-overlay',
    'ytd-engagement-panel-section-list-renderer[target-id="engagement-panel-ads"]',
    'ytm-statement-banner-renderer',
    'ytm-mealbar-promo-renderer',
    'ytm-companion-ad-renderer'
  ];

  const YOUTUBE_SPONSORED_SELECTORS = [
    'ytd-ad-slot-renderer',
    'ytd-in-feed-ad-layout-renderer',
    'ytd-display-ad-renderer',
    'ytd-promoted-sparkles-web-renderer',
    'ytd-promoted-sparkles-text-search-renderer',
    'ytd-compact-promoted-video-renderer',
    'ytd-search-pyv-renderer',
    'ytd-primetime-promo-renderer',
    'ytm-ad-slot-renderer',
    'ytm-promoted-sparkles-web-renderer',
    'ytm-promoted-sparkles-text-search-renderer',
    'ytm-promoted-video-renderer'
  ];

  const SKIP_BUTTON_SELECTORS = [
    '.ytp-skip-ad-button',
    '.ytp-ad-skip-button',
    '.ytp-ad-skip-button-modern',
    '.ytp-ad-skip-button-slot button',
    'button.ytp-ad-skip-button-modern'
  ];

  class YouTubeAdBlocker {
    constructor(onBlocked) {
      this.onBlocked = onBlocked;
      this.config = null;
      this.domObserver = null;
      this.playerObserver = null;
      this.observedPlayer = null;
      this.pendingNodes = new Set();
      this.rafScheduled = false;
      this.rafId = null;
      this.spaRefreshTimer = null;
      this.stopped = false;
      this.processed = new WeakSet();
      this.adShowingActive = false;
      this.savedAudio = null;
      this.adPollTimer = null;
      this.lastShortAdSkipped = null;
      this.boundSpaRefresh = () => this.onSpaNavigate();
    }

    start(config) {
      this.config = config;
      if (!config.effectiveEnabled) {
        this.stop();
        return;
      }
      this.stopped = false;

      window.addEventListener('yt-navigate-finish', this.boundSpaRefresh);
      window.addEventListener('yt-page-data-updated', this.boundSpaRefresh);
      window.addEventListener('state-navigateend', this.boundSpaRefresh);
      window.addEventListener('popstate', this.boundSpaRefresh);

      this.scanSubtree(document.documentElement);
      this.attachDomObserver();
      this.attachPlayerMonitor();
    }

    updateConfig(config) {
      this.config = config;
      if (!config.effectiveEnabled) {
        this.stop();
        this.restoreAudioAndPlayback();
        this.unhideAll();
        return;
      }

      this.processed = new WeakSet();
      this.start(config);
    }

    stop() {
      this.stopped = true;
      window.removeEventListener('yt-navigate-finish', this.boundSpaRefresh);
      window.removeEventListener('yt-page-data-updated', this.boundSpaRefresh);
      window.removeEventListener('state-navigateend', this.boundSpaRefresh);
      window.removeEventListener('popstate', this.boundSpaRefresh);

      if (this.spaRefreshTimer) {
        clearTimeout(this.spaRefreshTimer);
        this.spaRefreshTimer = null;
      }
      if (this.rafId !== null) {
        cancelAnimationFrame(this.rafId);
        this.rafId = null;
      }
      if (this.domObserver) {
        this.domObserver.disconnect();
        this.domObserver = null;
      }
      if (this.playerObserver) {
        this.playerObserver.disconnect();
        this.playerObserver = null;
        this.observedPlayer = null;
      }
      if (this.adPollTimer) {
        clearInterval(this.adPollTimer);
        this.adPollTimer = null;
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

    onSpaNavigate() {
      if (this.stopped || !this.config?.effectiveEnabled) return;
      this.lastShortAdSkipped = null;
      this.attachPlayerMonitor();
      this.scanSubtree(document.documentElement);
      if (this.spaRefreshTimer) {
        clearTimeout(this.spaRefreshTimer);
      }
      this.spaRefreshTimer = setTimeout(() => {
        this.spaRefreshTimer = null;
        if (!this.stopped && this.config?.effectiveEnabled) {
          this.attachPlayerMonitor();
          this.scanSubtree(document.documentElement);
        }
      }, 400);
    }

    attachDomObserver() {
      if (this.domObserver) return;
      const root = document.documentElement;
      if (!root) return;

      this.domObserver = new MutationObserver((mutations) => {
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
          this.rafId = requestAnimationFrame(() => this.flushPending());
        }
      });

      this.domObserver.observe(root, { childList: true, subtree: true });
    }

    flushPending() {
      this.rafScheduled = false;
      this.rafId = null;
      if (this.stopped || !this.config?.effectiveEnabled) {
        this.pendingNodes.clear();
        return;
      }

      const nodes = Array.from(this.pendingNodes);
      this.pendingNodes.clear();

      for (const node of nodes) {
        if (!node.isConnected) continue;
        if (node.id === 'movie_player' || node.querySelector?.('#movie_player')) {
          this.attachPlayerMonitor();
        }
        this.scanSubtree(node);
      }
    }

    hideElement(el, category) {
      if (!el || this.processed.has(el)) return;
      if (el.getAttribute('data-adshield-hidden') === 'true') {
        this.processed.add(el);
        return;
      }
      this.processed.add(el);
      el.setAttribute('data-adshield-hidden', 'true');
      this.onBlocked(category, 1);
    }

    scanSubtree(root) {
      if (!root || !this.config?.effectiveEnabled) return;
      const { blockBanners, blockSponsored } = this.config.settings;

      if (blockBanners) {
        this.matchAndHide(root, YOUTUBE_BANNER_SELECTORS.join(','), 'banner');
      }

      if (blockSponsored) {
        this.matchAndHide(root, YOUTUBE_SPONSORED_SELECTORS.join(','), 'sponsored');
        this.hidePromotedContainers(root);
        this.handleShortsAd();
      }
    }

    matchAndHide(root, selector, category) {
      try {
        if (root.matches && root.matches(selector)) {
          this.hideElement(root, category);
        }
        const nodes = root.querySelectorAll ? root.querySelectorAll(selector) : [];
        for (const n of nodes) {
          this.hideElement(n, category);
        }
      } catch {
        // Ignore invalid selector issues
      }
    }

    hidePromotedContainers(root) {
      if (!root.querySelectorAll) return;
      // Hide grid card wrappers only when they explicitly wrap an ad-slot renderer
      const adSlots = root.querySelectorAll(
        'ytd-rich-item-renderer ytd-ad-slot-renderer, ytd-reel-video-renderer ytd-ad-slot-renderer, ytm-rich-item-renderer ad-slot-renderer, ytm-video-with-context-renderer ad-slot-renderer'
      );
      for (const slot of adSlots) {
        const card = slot.closest(
          'ytd-rich-item-renderer, ytm-rich-item-renderer, ytm-video-with-context-renderer'
        );
        if (card) {
          this.hideElement(card, 'sponsored');
        }
      }
    }

    handleShortsAd() {
      if (!location.pathname.startsWith('/shorts')) return;
      const activeReel = document.querySelector('ytd-reel-video-renderer[is-active]');
      if (!activeReel) return;

      const hasAd =
        activeReel.querySelector('ytd-ad-slot-renderer, ad-badge-view-model') !== null;
      if (!hasAd || this.lastShortAdSkipped === activeReel) return;

      this.lastShortAdSkipped = activeReel;
      this.onBlocked('video', 1);
      const nextBtn = document.querySelector('#navigation-button-down button');
      if (nextBtn) {
        nextBtn.click();
      }
    }

    attachPlayerMonitor() {
      const player = document.getElementById('movie_player');
      if (!player) return;

      if (this.observedPlayer !== player) {
        if (this.playerObserver) {
          this.playerObserver.disconnect();
        }
        this.observedPlayer = player;
        this.playerObserver = new MutationObserver(() => this.handlePlayerState());
        this.playerObserver.observe(player, {
          attributes: true,
          attributeFilter: ['class']
        });
      }

      if (!this.adPollTimer) {
        this.adPollTimer = setInterval(() => this.handlePlayerState(), 250);
      }

      this.handlePlayerState();
    }

    handlePlayerState() {
      if (this.stopped) return;
      if (!this.config?.effectiveEnabled || !this.config.settings.blockVideoAds) {
        this.restoreAudioAndPlayback();
        return;
      }

      const player = document.getElementById('movie_player');
      if (!player) return;

      // Close overlay banners inside the player
      if (this.config.settings.blockBanners) {
        const overlayClose = player.querySelector('.ytp-ad-overlay-close-button');
        if (overlayClose) {
          overlayClose.click();
          this.onBlocked('banner', 1);
        }
      }

      const isAdPlaying =
        player.classList.contains('ad-showing') ||
        player.classList.contains('ad-interrupting');

      const video = player.querySelector('video.html5-main-video');

      if (isAdPlaying) {
        if (!this.adShowingActive) {
          this.adShowingActive = true;
          this.onBlocked('video', 1);
          if (video && !this.savedAudio) {
            this.savedAudio = {
              muted: video.muted,
              volume: video.volume
            };
          }
        }

        // Mute ad immediately
        if (video) {
          try {
            video.muted = true;
          } catch {
            // Ignore
          }
        }

        // Click skip button as soon as available
        for (const sel of SKIP_BUTTON_SELECTORS) {
          const skipBtn = player.querySelector(sel);
          if (skipBtn && skipBtn.offsetParent !== null) {
            skipBtn.click();
            break;
          }
        }

        // Dismiss ad survey prompt if shown
        const surveySkip = player.querySelector('.ytp-ad-survey-answer-button');
        if (surveySkip) {
          surveySkip.click();
        }

        // Fast-forward unskippable ad stream safely without breaking playback
        if (video && Number.isFinite(video.duration) && video.duration > 0) {
          try {
            if (video.currentTime < video.duration - 0.15) {
              video.currentTime = Math.max(0, video.duration - 0.1);
            }
          } catch {
            try {
              video.playbackRate = 16;
            } catch {
              // Ignore playbackRate errors
            }
          }
        }
      } else if (this.adShowingActive) {
        this.restoreAudioAndPlayback();
      }
    }

    restoreAudioAndPlayback() {
      this.adShowingActive = false;
      const video = document.querySelector('#movie_player video.html5-main-video');
      if (video) {
        try {
          if (video.playbackRate !== 1 && video.playbackRate > 2) {
            video.playbackRate = 1;
          }
          if (this.savedAudio) {
            video.muted = this.savedAudio.muted;
            video.volume = this.savedAudio.volume;
          }
        } catch {
          // Ignore restore errors
        }
      }
      this.savedAudio = null;
    }
  }

  window.AdShieldYouTube = YouTubeAdBlocker;
})();
