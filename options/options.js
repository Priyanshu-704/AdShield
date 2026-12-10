const toggleTrackers = document.getElementById('toggleTrackers');
const togglePopups = document.getElementById('togglePopups');
const toggleRedirects = document.getElementById('toggleRedirects');
const toggleVideoAds = document.getElementById('toggleVideoAds');
const toggleBanners = document.getElementById('toggleBanners');
const toggleSponsored = document.getElementById('toggleSponsored');

const customRulesInput = document.getElementById('customRulesInput');
const ruleSummaryBadge = document.getElementById('ruleSummaryBadge');
const ruleValidationNote = document.getElementById('ruleValidationNote');
const saveCustomRulesBtn = document.getElementById('saveCustomRulesBtn');

const filterListsContainer = document.getElementById('filterListsContainer');
const refreshListsBtn = document.getElementById('refreshListsBtn');

const whitelistForm = document.getElementById('whitelistForm');
const whitelistInput = document.getElementById('whitelistInput');
const whitelistList = document.getElementById('whitelistList');

const exportBtn = document.getElementById('exportBtn');
const importFileInput = document.getElementById('importFileInput');
const resetSettingsBtn = document.getElementById('resetSettingsBtn');
const toastEl = document.getElementById('toast');

let awaitingResetConfirm = false;
let resetConfirmTimer = null;

function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.add('visible');
  setTimeout(() => toastEl.classList.remove('visible'), 2600);
}

async function sendMessage(type, payload = {}) {
  return chrome.runtime.sendMessage({ type, payload });
}

function formatDate(iso) {
  if (!iso) return 'Bundled';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Bundled';
  return d.toLocaleString();
}

function renderFilterLists(filterLists = {}) {
  filterListsContainer.innerHTML = '';
  for (const list of Object.values(filterLists)) {
    const item = document.createElement('div');
    item.className = 'filter-list-item';

    const left = document.createElement('div');
    const name = document.createElement('div');
    name.className = 'filter-list-name';
    name.textContent = list.name;

    const meta = document.createElement('div');
    meta.className = 'filter-list-meta';
    meta.textContent = `${list.ruleCount || 0} rules • Updated ${formatDate(list.lastUpdated)}`;
    left.append(name, meta);

    const tag = document.createElement('span');
    tag.className = 'filter-status-tag';
    tag.textContent = list.enabled ? 'Active' : 'Disabled';

    item.append(left, tag);
    filterListsContainer.appendChild(item);
  }
}

function renderWhitelist(whitelist = []) {
  whitelistList.innerHTML = '';
  if (whitelist.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = 'No whitelisted domains configured.';
    whitelistList.appendChild(empty);
    return;
  }

  for (const domain of whitelist) {
    const row = document.createElement('div');
    row.className = 'whitelist-item';

    const name = document.createElement('span');
    name.textContent = domain;

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-secondary';
    btn.textContent = 'Remove';
    btn.addEventListener('click', async () => {
      await sendMessage('TOGGLE_WHITELIST', { domain, whitelisted: false });
      showToast(`Removed ${domain} from whitelist`);
      await loadOptions();
    });

    row.append(name, btn);
    whitelistList.appendChild(row);
  }
}

async function updateCustomRuleValidation(lines) {
  const res = await sendMessage('VALIDATE_CUSTOM_RULES', { customRules: lines });
  if (res?.ok) {
    const total = (res.networkCount || 0) + (res.cosmeticCount || 0);
    ruleSummaryBadge.textContent = `${total} active`;
    ruleValidationNote.textContent =
      res.errors?.length > 0 ? res.errors.slice(0, 2).join(' | ') : '';
  }
}

function renderSettings(settings) {
  toggleTrackers.checked = Boolean(settings.blockTrackers);
  togglePopups.checked = Boolean(settings.blockPopups);
  toggleRedirects.checked = Boolean(settings.blockRedirects);
  toggleVideoAds.checked = Boolean(settings.blockVideoAds);
  toggleBanners.checked = Boolean(settings.blockBanners);
  toggleSponsored.checked = Boolean(settings.blockSponsored);

  const rules = settings.customRules || [];
  customRulesInput.value = rules.join('\n');
  updateCustomRuleValidation(rules);

  renderFilterLists(settings.filterLists);
  renderWhitelist(settings.whitelist);
}

async function loadOptions() {
  const state = await sendMessage('GET_STATE');
  if (state?.settings) {
    renderSettings(state.settings);
  }
}

async function saveToggle(key, value, label) {
  const res = await sendMessage('UPDATE_SETTINGS', { [key]: value });
  if (res?.ok) {
    showToast(`${label} ${value ? 'enabled' : 'disabled'}`);
    renderSettings(res.settings);
  }
}

toggleTrackers.addEventListener('change', () =>
  saveToggle('blockTrackers', toggleTrackers.checked, 'Tracker blocking')
);
togglePopups.addEventListener('change', () =>
  saveToggle('blockPopups', togglePopups.checked, 'Pop-up blocking')
);
toggleRedirects.addEventListener('change', () =>
  saveToggle('blockRedirects', toggleRedirects.checked, 'Click-hijack & redirect protection')
);
toggleVideoAds.addEventListener('change', () =>
  saveToggle('blockVideoAds', toggleVideoAds.checked, 'Video ad blocking')
);
toggleBanners.addEventListener('change', () =>
  saveToggle('blockBanners', toggleBanners.checked, 'Banner ad blocking')
);
toggleSponsored.addEventListener('change', () =>
  saveToggle('blockSponsored', toggleSponsored.checked, 'Sponsored content blocking')
);

saveCustomRulesBtn.addEventListener('click', async () => {
  const lines = customRulesInput.value
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  const res = await sendMessage('UPDATE_SETTINGS', { customRules: lines });
  if (res?.ok) {
    renderSettings(res.settings);
    if (res.compileErrors?.length) {
      showToast('Custom rules saved with warnings');
    } else {
      showToast('Custom filter rules compiled and applied');
    }
  }
});

refreshListsBtn.addEventListener('click', async () => {
  const res = await sendMessage('REFRESH_FILTER_LISTS');
  if (res?.ok) {
    renderSettings(res.settings);
    showToast('Filter lists verified and refreshed');
  }
});

whitelistForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const domain = whitelistInput.value.trim();
  if (!domain) return;
  const res = await sendMessage('TOGGLE_WHITELIST', { domain, whitelisted: true });
  if (res?.ok) {
    whitelistInput.value = '';
    showToast(`Added ${domain} to whitelist`);
    await loadOptions();
  } else {
    showToast(res?.error || 'Enter a valid domain name');
  }
});

exportBtn.addEventListener('click', async () => {
  const res = await sendMessage('EXPORT_DATA');
  if (!res?.ok) return;
  const blob = new Blob([JSON.stringify(res.bundle, null, 2)], {
    type: 'application/json'
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `adshield-backup-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
  showToast('Exported AdShield settings & whitelist');
});

importFileInput.addEventListener('change', async () => {
  const file = importFileInput.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    const bundle = JSON.parse(text);
    const res = await sendMessage('IMPORT_DATA', { bundle });
    if (res?.ok) {
      renderSettings(res.settings);
      showToast('Imported settings and whitelist');
    } else {
      showToast(res?.error || 'Failed to import file');
    }
  } catch {
    showToast('Invalid JSON file');
  } finally {
    importFileInput.value = '';
  }
});

resetSettingsBtn.addEventListener('click', async () => {
  if (!awaitingResetConfirm) {
    awaitingResetConfirm = true;
    resetSettingsBtn.textContent = 'Click again to confirm reset';
    resetConfirmTimer = setTimeout(() => {
      awaitingResetConfirm = false;
      resetSettingsBtn.textContent = 'Reset to Defaults';
    }, 3500);
    return;
  }

  clearTimeout(resetConfirmTimer);
  awaitingResetConfirm = false;
  resetSettingsBtn.textContent = 'Reset to Defaults';

  const res = await sendMessage('RESET_SETTINGS');
  if (res?.ok) {
    renderSettings(res.settings);
    showToast('All settings reset to defaults');
  }
});

loadOptions();
