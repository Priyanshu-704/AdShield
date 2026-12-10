# AdShield – Advanced YouTube & Website Ad Blocker

**AdShield** is a Manifest V3 Chrome extension built for fast, privacy-respecting ad and tracker blocking across YouTube, social media platforms, news websites, streaming platforms, and general web browsing.

> **Important Note:** No browser extension can guarantee 100% ad removal across every website, particularly when platforms serve first-party server-stitched ads or alter DOM structures. AdShield is designed to respect core website functionality and does **not** bypass paid subscriptions, paywalls, or authentication walls.

---

## Features

- **Manifest V3 Declarative Net Request Engine**: Blocks major ad servers, tracking pixels, video ad endpoints, and pop-up/redirect networks at the network layer before requests leave the browser.
- **YouTube Ad Blocking**:
  - Strips `adPlacements`, `playerAds`, `adSlots`, and feed ad renderers from YouTube player and browse payloads.
  - Mutes, clicks skip buttons, and fast-forwards unskippable ad streams cleanly without breaking regular video playback.
  - Skips ad reels in YouTube Shorts and hides masthead banners and promoted cards.
  - Automatically adapts to YouTube SPA navigation (`yt-navigate-finish` / `yt-page-data-updated`) without needing page refreshes.
- **Website & Social Media Smart Detection**:
  - Uses a `requestAnimationFrame`-throttled `MutationObserver` and `WeakSet` tracking to detect dynamically injected ads without infinite observer loops.
  - Platform-aware filtering for **Instagram**, **Facebook**, **X (Twitter)**, **Twitch**, news sites, shopping sites, and streaming sites.
  - Blocks unsolicited pop-ups, pop-under `window.open` traps, and unrequested `Notification.requestPermission` prompts.
- **Dashboard & Popup UI**:
  - Dark-themed interface with purple/blue accents and animated toggle switches.
  - Live stats: Total ads blocked, Blocked today, Blocked this week, Websites protected, 7-day bar chart, and Category breakdown.
  - One-click **Global ON/OFF**, **Pause Protection (30 minutes)**, and **Whitelist Website** controls.
- **Advanced Settings**:
  - Individual toggles for Trackers, Pop-ups, Video Ads, Banners, and Sponsored Content.
  - Custom filter rules compiler supporting EasyList-style network filters (`||domain^`, `@@||allow.com^`) and CSS cosmetic rules (`example.com##.selector`).
  - JSON export/import for whitelist & settings, plus one-click reset to defaults.
- **Privacy First**: Zero analytics, zero telemetry, zero browsing history collection—all preferences and statistics stay locally in `chrome.storage.local`.

---

## Project Structure

```text
AdShield/
├── manifest.json
├── background/
│   └── service-worker.js
├── content/
│   ├── content.js
│   ├── page-interceptor.js
│   ├── youtube.js
│   ├── generic-ads.js
│   └── styles.css
├── popup/
│   ├── popup.html
│   ├── popup.css
│   └── popup.js
├── dashboard/
│   ├── dashboard.html
│   ├── dashboard.css
│   └── dashboard.js
├── options/
│   ├── options.html
│   ├── options.css
│   └── options.js
├── rules/
│   └── rules.json
├── filters/
│   └── filter-manager.js
├── icons/
│   ├── icon16.png
│   ├── icon48.png
│   └── icon128.png
└── README.md
```

---

## Installation Instructions

### Windows (Google Chrome / Edge / Brave)
1. Download or clone the `AdShield` folder to a permanent location, such as `C:\Users\<YourUsername>\Extensions\AdShield`.
2. Verify that `manifest.json` is directly inside the `AdShield` folder.
3. Follow the **Load in Chrome** steps below.

### Ubuntu / Linux (Google Chrome / Chromium)
1. Place the `AdShield` directory in a persistent path such as `~/AdShield`:
   ```bash
   ls -la ~/AdShield/manifest.json
   ```
2. Ensure read permissions are set for your user:
   ```bash
   chmod -R u+rX ~/AdShield
   ```
3. Follow the **Load in Chrome** steps below.

### Mobile Devices (Android Chromium Browsers & Mobile Web)
- **Supported Mobile Browsers**: Android Chromium-based browsers that support Manifest V3 Chrome extensions (such as **Mises Browser**, **Lemur Browser**, **Kiwi Browser**, **Quetta Browser**, and **Microsoft Edge Canary for Android**).
  > *Platform limitation:* Standard Google Chrome on Android and browsers on iOS/iPadOS do not support installing unpacked Chrome extensions.
- **How to Install on Android Extension-Capable Browsers**:
  1. Package the `AdShield` folder into a `.zip` file (with `manifest.json` at the root of the archive) or copy the `AdShield` folder onto your Android device storage.
  2. Open `chrome://extensions` (or the browser's **Extensions** menu) and enable **Developer mode**.
  3. Tap **Load unpacked** (or **+ from .zip/.crx**) and select the `AdShield` folder or `.zip` archive.
- **Mobile Web Support**:
  - Supports mobile YouTube (`m.youtube.com` `ytm-*` ad slots, mobile video player, `state-navigateend` SPA events), mobile Facebook (`m.facebook.com`), mobile Instagram/X/Twitch, AMP sticky ads (`amp-sticky-ad`), touch gesture (`touchstart`/`touchend`) popup filtering, and touch-responsive Popup/Dashboard/Options layouts (`44px` touch targets and narrow/full-tab viewport adaptation).

### Load the Extension Using `chrome://extensions`
1. Open Google Chrome (or a Chromium-based browser).
2. Navigate to `chrome://extensions` in the address bar.
3. Enable **Developer mode** using the toggle in the top-right corner.
4. Click **Load unpacked**.
5. Select the `AdShield` folder (the directory containing `manifest.json`).
6. Pin **AdShield** to your toolbar via the puzzle-piece Extensions icon for quick access to the popup.

---

## Testing Instructions

After loading AdShield in `chrome://extensions`:

1. **Verify Extension Initialization**:
   - Click the AdShield toolbar icon to open the popup.
   - Confirm the global toggle is **ON** and open **Dashboard** and **Settings** to verify both pages load cleanly without errors in `chrome://extensions` → **Inspect views: service worker**.
2. **YouTube Homepage**:
   - Visit `https://www.youtube.com`.
   - Confirm masthead banners and `ytd-ad-slot-renderer` sponsored feed cards are hidden while regular video thumbnails and navigation remain intact.
3. **YouTube Video Playback & SPA Navigation**:
   - Click into several videos from the homepage and suggested sidebar (without refreshing).
   - Verify normal video playback starts smoothly, audio/volume remains under your control, and pre-roll/mid-roll ads are skipped or fast-forwarded.
4. **YouTube Shorts**:
   - Open `https://www.youtube.com/shorts` and scroll through Shorts.
   - Verify organic Shorts play normally and sponsored ad Shorts are skipped automatically.
5. **Social Media (Instagram, Facebook, X)**:
   - Scroll feeds on `instagram.com`, `facebook.com`, and `x.com`.
   - Verify posts explicitly marked `Sponsored` / `Ad` / `Promoted` are hidden while organic posts and media remain intact.
6. **News Websites & Dynamic Ads**:
   - Visit ad-heavy news sites (e.g., major news portals with Taboola/Outbrain widgets or Google AdSense/DoubleClick slots).
   - Scroll down to trigger lazy-loaded ad slots and verify the popup/dashboard counter increments as network requests and DOM ad containers are blocked.
7. **Pop-up & Whitelist / Pause Tests**:
   - Test a page with `window.open` pop-up ads or test scripts; verify unsolicited third-party pop-ups are neutralized.
   - Click **Whitelist Website** in the popup on a test site, reload, and verify AdShield shows **Whitelisted** (`OFF` badge) and allows ads on that domain.
   - Remove the site from the whitelist or test **Pause Protection (30m)** and **Resume Protection**.
8. **Mobile Viewport & Mobile Web Testing**:
   - On Android (via an extension-capable Chromium browser) or Desktop Chrome DevTools (**Toggle device toolbar** → mobile preset):
   - Visit `https://m.youtube.com` and verify mobile `ytm-*` ad renderers are hidden and video ads are muted/skipped.
   - Open the AdShield popup, Dashboard, and Options pages at narrow mobile widths (`320px–412px`) to verify touch-friendly layout with zero horizontal overflow.

---

## Troubleshooting Guide

- **Extension errors or "Service worker inactive"**:
  - Open `chrome://extensions`, click the **Reload** (`↻`) button on the AdShield card, and refresh the active browser tab.
- **Badge count stays empty on a page**:
  - Make sure you loaded AdShield as an unpacked extension (which enables `declarativeNetRequestFeedback` debug counters) and that protection is not paused or whitelisted for that site.
- **A website layout looks broken or a needed element is hidden**:
  - Open the AdShield popup and click **Pause Protection (30m)** or **Whitelist Website**, then refresh the page.
  - Check **Settings → Custom Filter Rules** to ensure no overly broad cosmetic selector (e.g. `##div`) was added.
- **YouTube video stutters or shows an ad warning**:
  - Clear YouTube site cache or reload the tab, ensure **Block Video Ads** is enabled in **Settings**, and verify no conflicting ad-blocking extensions are running simultaneously.

---

## Updating Filter Lists

AdShield uses a bundled Manifest V3 static ruleset (`rules/rules.json`) plus dynamic custom rules compiled by `filters/filter-manager.js`.

### Option A: Add Rules via the UI (No Reload Needed)
1. Click the AdShield icon → **Settings**.
2. In **Custom Filter Rules**, add EasyList/EasyPrivacy-style network rules or cosmetic selectors:
   - Block a domain: `||adserver.example.com^`
   - Block third-party scripts from a host: `||tracker.example.com^$script,third-party`
   - Allow an exception: `@@||trusted-partner.example.com^`
   - Hide a DOM element on a site: `news-site.com##.sponsored-box`
3. Click **Save Custom Rules** to compile and activate immediately.

### Option B: Update Bundled `rules/rules.json`
1. Edit `rules/rules.json` using standard Chrome `declarativeNetRequest` rule objects grouped by ID range:
   - `1001–1999`: Banner & display ad rules (`blockBanners`)
   - `2001–2999`: Tracker & analytics rules (`blockTrackers`)
   - `3001–3999`: Video & YouTube ad rules (`blockVideoAds`)
   - `4001–4999`: Pop-up & redirect rules (`blockPopups`)
2. Validate JSON syntax and unique rule IDs.
3. Go to `chrome://extensions` and click **Reload** (`↻`) on AdShield, then click **Update Filter Lists** in **Settings** to refresh metadata counts.
