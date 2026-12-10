const globalToggle = document.getElementById('globalToggle');
const globalStatusLabel = document.getElementById('globalStatusLabel');
const totalBlockedEl = document.getElementById('totalBlocked');
const todayBlockedEl = document.getElementById('todayBlocked');
const weekBlockedEl = document.getElementById('weekBlocked');
const sitesProtectedCountEl = document.getElementById('sitesProtectedCount');
const todayDateLabel = document.getElementById('todayDateLabel');
const weekKeyLabel = document.getElementById('weekKeyLabel');

const currentSiteBadge = document.getElementById('currentSiteBadge');
const currentSiteStatusText = document.getElementById('currentSiteStatusText');
const currentSiteDomain = document.getElementById('currentSiteDomain');
const currentSiteSub = document.getElementById('currentSiteSub');
const currentPauseBtn = document.getElementById('currentPauseBtn');
const currentWhitelistBtn = document.getElementById('currentWhitelistBtn');

const weeklyChart = document.getElementById('weeklyChart');
const categoryBreakdown = document.getElementById('categoryBreakdown');
const addWhitelistForm = document.getElementById('addWhitelistForm');
const whitelistDomainInput = document.getElementById('whitelistDomainInput');
const whitelistList = document.getElementById('whitelistList');
const pausedSection = document.getElementById('pausedSection');
const pausedList = document.getElementById('pausedList');
const topSitesList = document.getElementById('topSitesList');
const clearStatsBtn = document.getElementById('clearStatsBtn');
const toastEl = document.getElementById('toast');

let stateCache = null;
let confirmClearTimer = null;
let awaitingClearConfirm = false;

function formatNum(n) {
  return Number(n || 0).toLocaleString();
}

function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.add('visible');
  setTimeout(() => toastEl.classList.remove('visible'), 2600);
}

async function sendMessage(type, payload = {}) {
  return chrome.runtime.sendMessage({ type, payload });
}

function getLast7Days() {
  const days = [];
  for (let i = 6; i >= 0; i--) {
    const d = new Date();
    d.setDate(d.getDate() - i);
    const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(
      d.getDate()
    ).padStart(2, '0')}`;
    const label = d.toLocaleDateString(undefined, { weekday: 'short' });
    days.push({ key, label });
  }
  return days;
}

function renderWeeklyChart(dailyHistory = {}) {
  const days = getLast7Days();
  const values = days.map((d) => Number(dailyHistory[d.key] || 0));
  const maxVal = Math.max(1, ...values);

  weeklyChart.innerHTML = '';
  days.forEach((day, idx) => {
    const val = values[idx];
    const pct = Math.round((val / maxVal) * 100);

    const col = document.createElement('div');
    col.className = 'bar-col';

    const countEl = document.createElement('div');
    countEl.className = 'bar-count';
    countEl.textContent = formatNum(val);

    const track = document.createElement('div');
    track.className = 'bar-track';

    const fill = document.createElement('div');
    fill.className = 'bar-fill';
    fill.style.height = `${Math.max(val > 0 ? 8 : 3, pct)}%`;

    const label = document.createElement('div');
    label.className = 'bar-label';
    label.textContent = day.label;

    track.appendChild(fill);
    col.append(countEl, track, label);
    weeklyChart.appendChild(col);
  });
}

function renderCategories(categoryCounts = {}) {
  const categories = [
    { key: 'video', label: 'Video & YouTube Ads' },
    { key: 'banner', label: 'Banner & Display Ads' },
    { key: 'tracker', label: 'Trackers & Analytics' },
    { key: 'sponsored', label: 'Sponsored Widgets & Posts' },
    { key: 'popup', label: 'Pop-ups & Redirects' }
  ];

  const total = categories.reduce((acc, c) => acc + Number(categoryCounts[c.key] || 0), 0);
  categoryBreakdown.innerHTML = '';

  for (const cat of categories) {
    const count = Number(categoryCounts[cat.key] || 0);
    const pct = total > 0 ? Math.round((count / total) * 100) : 0;

    const row = document.createElement('div');
    row.className = 'category-row';

    const meta = document.createElement('div');
    meta.className = 'category-meta';

    const name = document.createElement('span');
    name.className = 'category-name';
    name.textContent = cat.label;

    const val = document.createElement('span');
    val.className = 'category-val';
    val.textContent = `${formatNum(count)} (${pct}%)`;

    const track = document.createElement('div');
    track.className = 'progress-track';

    const fill = document.createElement('div');
    fill.className = 'progress-fill';
    fill.style.width = `${pct}%`;

    track.appendChild(fill);
    meta.append(name, val);
    row.append(meta, track);
    categoryBreakdown.appendChild(row);
  }
}

function renderCurrentSite(settings, currentTab) {
  const domain = currentTab?.domain || '';
  const status = currentTab?.status || {};

  currentSiteBadge.className = 'status-badge';

  if (!domain) {
    currentSiteDomain.textContent = 'No active website tab';
    currentSiteSub.textContent = 'Open a website in another tab to manage per-site protection here.';
    currentSiteStatusText.textContent = settings.globalEnabled ? 'Standby' : 'Global OFF';
    currentSiteBadge.classList.add('disabled');
    currentPauseBtn.disabled = true;
    currentWhitelistBtn.disabled = true;
    return;
  }

  currentSiteDomain.textContent = domain;
  currentWhitelistBtn.disabled = false;
  currentPauseBtn.disabled = !settings.globalEnabled || status.isWhitelisted;

  if (!settings.globalEnabled) {
    currentSiteBadge.classList.add('disabled');
    currentSiteStatusText.textContent = 'Global Protection OFF';
    currentSiteSub.textContent = 'Turn on global protection in the top bar to shield this site.';
    currentPauseBtn.textContent = 'Pause 30m';
    currentWhitelistBtn.textContent = status.isWhitelisted ? 'Enable on This Site' : 'Disable on This Site';
  } else if (status.isWhitelisted) {
    currentSiteBadge.classList.add('whitelisted');
    currentSiteStatusText.textContent = 'Whitelisted';
    currentSiteSub.textContent = 'Ad blocking is disabled for this website.';
    currentPauseBtn.textContent = 'Pause 30m';
    currentWhitelistBtn.textContent = 'Enable on This Site';
  } else if (status.isPaused) {
    currentSiteBadge.classList.add('paused');
    const mins = Math.max(1, Math.ceil((status.pauseExpiresAt - Date.now()) / 60000));
    currentSiteStatusText.textContent = `Paused (${mins}m left)`;
    currentSiteSub.textContent = 'Protection is temporarily paused.';
    currentPauseBtn.textContent = 'Resume Protection';
    currentWhitelistBtn.textContent = 'Disable on This Site';
  } else {
    currentSiteStatusText.textContent = 'Protected';
    currentSiteSub.textContent = `Ads & trackers are actively blocked (${formatNum(
      currentTab.tabBlocked
    )} on active tab).`;
    currentPauseBtn.textContent = 'Pause 30m';
    currentWhitelistBtn.textContent = 'Disable on This Site';
  }
}

function renderWhitelistAndPaused(settings) {
  const whitelist = settings.whitelist || [];
  whitelistList.innerHTML = '';

  if (whitelist.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = 'No websites whitelisted. All websites are protected.';
    whitelistList.appendChild(empty);
  } else {
    for (const domain of whitelist) {
      const item = document.createElement('div');
      item.className = 'site-item';

      const left = document.createElement('div');
      const name = document.createElement('div');
      name.className = 'site-item-name';
      name.textContent = domain;
      const meta = document.createElement('div');
      meta.className = 'site-item-meta';
      meta.textContent = 'Protection disabled';
      left.append(name, meta);

      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'btn btn-secondary';
      removeBtn.textContent = 'Re-enable';
      removeBtn.addEventListener('click', async () => {
        await sendMessage('TOGGLE_WHITELIST', { domain, whitelisted: false });
        showToast(`Re-enabled protection for ${domain}`);
        await loadState();
      });

      item.append(left, removeBtn);
      whitelistList.appendChild(item);
    }
  }

  const now = Date.now();
  const activePaused = Object.entries(settings.pausedSites || {}).filter(([, exp]) => exp > now);
  pausedList.innerHTML = '';
  pausedSection.hidden = activePaused.length === 0;

  for (const [domain, exp] of activePaused) {
    const mins = Math.max(1, Math.ceil((exp - now) / 60000));
    const item = document.createElement('div');
    item.className = 'site-item';

    const left = document.createElement('div');
    const name = document.createElement('div');
    name.className = 'site-item-name';
    name.textContent = domain;
    const meta = document.createElement('div');
    meta.className = 'site-item-meta';
    meta.textContent = `Paused • ${mins}m remaining`;
    left.append(name, meta);

    const resumeBtn = document.createElement('button');
    resumeBtn.type = 'button';
    resumeBtn.className = 'btn btn-primary';
    resumeBtn.textContent = 'Resume';
    resumeBtn.addEventListener('click', async () => {
      await sendMessage('RESUME_SITE', { domain });
      showToast(`Resumed protection on ${domain}`);
      await loadState();
    });

    item.append(left, resumeBtn);
    pausedList.appendChild(item);
  }
}

function renderTopSites(sitesProtected = {}) {
  const entries = Object.entries(sitesProtected)
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8);

  topSitesList.innerHTML = '';
  if (entries.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = 'Browse websites to see per-domain blocking statistics.';
    topSitesList.appendChild(empty);
    return;
  }

  for (const [domain, count] of entries) {
    const item = document.createElement('div');
    item.className = 'site-item';

    const name = document.createElement('span');
    name.className = 'site-item-name';
    name.textContent = domain;

    const val = document.createElement('span');
    val.className = 'site-item-meta';
    val.textContent = `${formatNum(count)} blocked`;

    item.append(name, val);
    topSitesList.appendChild(item);
  }
}

function render(state) {
  stateCache = state;
  const { settings, stats, currentTab } = state;

  globalToggle.checked = Boolean(settings.globalEnabled);
  globalStatusLabel.textContent = settings.globalEnabled
    ? 'Protection Active'
    : 'Protection Off';

  totalBlockedEl.textContent = formatNum(stats.totalBlocked);
  todayBlockedEl.textContent = formatNum(stats.todayBlocked);
  weekBlockedEl.textContent = formatNum(stats.weekBlocked);
  const protectedCount = Object.keys(stats.sitesProtected || {}).length;
  sitesProtectedCountEl.textContent = formatNum(protectedCount);

  todayDateLabel.textContent = stats.todayDate || 'Today';
  weekKeyLabel.textContent = stats.weekKey || 'This week';

  renderCurrentSite(settings, currentTab);
  renderWeeklyChart(stats.dailyHistory);
  renderCategories(stats.categoryCounts);
  renderWhitelistAndPaused(settings);
  renderTopSites(stats.sitesProtected);
}

async function loadState() {
  const state = await sendMessage('GET_STATE');
  if (state && state.settings) {
    render(state);
  }
}

globalToggle.addEventListener('change', async () => {
  await sendMessage('TOGGLE_GLOBAL', { enabled: globalToggle.checked });
  showToast(globalToggle.checked ? 'Global protection enabled' : 'Global protection disabled');
  await loadState();
});

currentPauseBtn.addEventListener('click', async () => {
  const domain = stateCache?.currentTab?.domain;
  if (!domain) return;
  if (stateCache.currentTab.status.isPaused) {
    await sendMessage('RESUME_SITE', { domain });
    showToast(`Resumed protection on ${domain}`);
  } else {
    await sendMessage('PAUSE_SITE', { domain, minutes: 30 });
    showToast(`Paused protection on ${domain} for 30 minutes`);
  }
  await loadState();
});

currentWhitelistBtn.addEventListener('click', async () => {
  const domain = stateCache?.currentTab?.domain;
  if (!domain) return;
  const nextWhitelist = !stateCache.currentTab.status.isWhitelisted;
  await sendMessage('TOGGLE_WHITELIST', { domain, whitelisted: nextWhitelist });
  showToast(nextWhitelist ? `Whitelisted ${domain}` : `Re-enabled protection on ${domain}`);
  await loadState();
});

addWhitelistForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const raw = whitelistDomainInput.value.trim();
  if (!raw) return;
  const res = await sendMessage('TOGGLE_WHITELIST', { domain: raw, whitelisted: true });
  if (res?.ok) {
    whitelistDomainInput.value = '';
    showToast(`Added ${raw} to whitelist`);
    await loadState();
  } else {
    showToast(res?.error || 'Please enter a valid domain name');
  }
});

clearStatsBtn.addEventListener('click', async () => {
  if (!awaitingClearConfirm) {
    awaitingClearConfirm = true;
    clearStatsBtn.textContent = 'Click again to confirm';
    confirmClearTimer = setTimeout(() => {
      awaitingClearConfirm = false;
      clearStatsBtn.textContent = 'Clear Statistics';
    }, 3500);
    return;
  }

  clearTimeout(confirmClearTimer);
  awaitingClearConfirm = false;
  clearStatsBtn.textContent = 'Clear Statistics';
  await sendMessage('CLEAR_STATS');
  showToast('Blocking statistics cleared');
  await loadState();
});

loadState();
setInterval(loadState, 5000);
