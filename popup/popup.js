const globalToggle = document.getElementById('globalToggle');
const statusBadge = document.getElementById('statusBadge');
const statusText = document.getElementById('statusText');
const pauseTimer = document.getElementById('pauseTimer');
const siteDomain = document.getElementById('siteDomain');
const siteSub = document.getElementById('siteSub');
const pageBlockedCount = document.getElementById('pageBlockedCount');
const todayBlockedCount = document.getElementById('todayBlockedCount');
const totalBlockedCount = document.getElementById('totalBlockedCount');
const pauseBtn = document.getElementById('pauseBtn');
const pauseBtnText = document.getElementById('pauseBtnText');
const whitelistBtn = document.getElementById('whitelistBtn');
const whitelistBtnText = document.getElementById('whitelistBtnText');
const dashboardBtn = document.getElementById('dashboardBtn');
const settingsBtn = document.getElementById('settingsBtn');

let currentState = null;

function formatNumber(n) {
  return Number(n || 0).toLocaleString();
}

function formatRemaining(expiresAt) {
  const diffMs = Math.max(0, expiresAt - Date.now());
  const mins = Math.ceil(diffMs / 60000);
  return `${mins}m left`;
}

async function sendMessage(type, payload = {}) {
  return chrome.runtime.sendMessage({ type, payload });
}

function renderState(state) {
  currentState = state;
  const { settings, stats, currentTab } = state;
  const tabStatus = currentTab?.status || {};
  const domain = currentTab?.domain || '';

  globalToggle.checked = Boolean(settings.globalEnabled);
  pageBlockedCount.textContent = formatNumber(currentTab?.tabBlocked || 0);
  todayBlockedCount.textContent = formatNumber(stats?.todayBlocked || 0);
  totalBlockedCount.textContent = formatNumber(stats?.totalBlocked || 0);

  statusBadge.className = 'status-pill';
  pauseTimer.textContent = '';

  if (!domain) {
    siteDomain.textContent = 'Browser Page';
    siteSub.textContent = 'AdShield operates on standard HTTP/HTTPS websites';
    statusBadge.classList.add('disabled');
    statusText.textContent = settings.globalEnabled ? 'Standby' : 'Disabled';
    pauseBtn.disabled = true;
    whitelistBtn.disabled = true;
    return;
  }

  siteDomain.textContent = domain;
  pauseBtn.disabled = !settings.globalEnabled || tabStatus.isWhitelisted;
  whitelistBtn.disabled = false;

  if (!settings.globalEnabled) {
    statusBadge.classList.add('disabled');
    statusText.textContent = 'Global OFF';
    siteSub.textContent = 'AdShield protection is turned off globally';
    pauseBtnText.textContent = 'Pause Protection (30m)';
    pauseBtn.classList.remove('active-state');
  } else if (tabStatus.isWhitelisted) {
    statusBadge.classList.add('whitelisted');
    statusText.textContent = 'Whitelisted';
    siteSub.textContent = 'Ads are allowed on this trusted website';
    pauseBtnText.textContent = 'Pause Protection (30m)';
    pauseBtn.classList.remove('active-state');
  } else if (tabStatus.isPaused) {
    statusBadge.classList.add('paused');
    statusText.textContent = 'Paused';
    pauseTimer.textContent = formatRemaining(tabStatus.pauseExpiresAt);
    siteSub.textContent = 'Protection is temporarily paused on this site';
    pauseBtnText.textContent = 'Resume Protection';
    pauseBtn.classList.add('active-state');
  } else {
    statusText.textContent = 'Protected';
    siteSub.textContent = 'Blocking ads, trackers & click redirects';
    pauseBtnText.textContent = 'Pause Protection (30m)';
    pauseBtn.classList.remove('active-state');
  }

  if (tabStatus.isWhitelisted) {
    whitelistBtnText.textContent = 'Remove from Whitelist';
    whitelistBtn.classList.add('active-state');
  } else {
    whitelistBtnText.textContent = 'Whitelist Website';
    whitelistBtn.classList.remove('active-state');
  }
}

async function loadState() {
  try {
    const state = await sendMessage('GET_STATE');
    if (state && state.settings) {
      renderState(state);
    }
  } catch (err) {
    siteDomain.textContent = 'Unavailable';
    siteSub.textContent = err?.message || 'Unable to reach background worker';
  }
}

globalToggle.addEventListener('change', async () => {
  await sendMessage('TOGGLE_GLOBAL', { enabled: globalToggle.checked });
  await loadState();
});

pauseBtn.addEventListener('click', async () => {
  const domain = currentState?.currentTab?.domain;
  if (!domain) return;

  if (currentState.currentTab.status.isPaused) {
    await sendMessage('RESUME_SITE', { domain });
  } else {
    await sendMessage('PAUSE_SITE', { domain, minutes: 30 });
  }
  await loadState();
});

whitelistBtn.addEventListener('click', async () => {
  const domain = currentState?.currentTab?.domain;
  if (!domain) return;

  const isWhitelisted = currentState.currentTab.status.isWhitelisted;
  await sendMessage('TOGGLE_WHITELIST', { domain, whitelisted: !isWhitelisted });
  await loadState();
});

dashboardBtn.addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/dashboard.html') });
  window.close();
});

settingsBtn.addEventListener('click', () => {
  if (typeof chrome.runtime.openOptionsPage === 'function') {
    chrome.runtime.openOptionsPage(() => {
      if (chrome.runtime.lastError) {
        chrome.tabs.create({ url: chrome.runtime.getURL('options/options.html') });
      }
      window.close();
    });
  } else {
    chrome.tabs.create({ url: chrome.runtime.getURL('options/options.html') });
    window.close();
  }
});

loadState();
