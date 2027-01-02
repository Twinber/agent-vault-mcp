import {
  app,
  copyTextFallback,
  el,
  runSafe,
  runtime,
  showToast,
} from './state.js';
import { escapeHtml } from './utils.js';

let _onProfileChanged = async () => {};
let _devicePollTimer = null;
let _deviceFlowActive = null; // { label, url, device_code, client_id, intervalSec, expiresAtMs }
let _activeConnectTab = 'device'; // 'device' | 'pair' | 'token'
let _pendingDeleteId = null;
let _editingProfileId = null;

function hostFromUrl(rawUrl) {
  try {
    return new URL(rawUrl).host;
  } catch {
    return String(rawUrl || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  }
}

export function configureProfilesView({ onProfileChanged }) {
  _onProfileChanged = onProfileChanged;
}

export function stopDevicePolling() {
  if (_devicePollTimer) {
    clearTimeout(_devicePollTimer);
    _devicePollTimer = null;
  }
  _deviceFlowActive = null;
}

export function getActiveProfile() {
  const list = runtime.profiles?.profiles || [];
  const activeId = runtime.profiles?.active_profile_id;
  return list.find((p) => p.id === activeId) || list.find((p) => p.active) || null;
}

export function setProfilesState(profilesPayload) {
  if (!profilesPayload || !Array.isArray(profilesPayload.profiles)) return;
  runtime.profiles = {
    active_profile_id: profilesPayload.active_profile_id || null,
    profiles: profilesPayload.profiles,
  };
  renderProfileMenuButton();
  renderProfileDropdown();
  renderManageProfilesList();
}

export function renderProfileMenuButton() {
  if (!el.btnProfileMenu) return;
  const active = getActiveProfile();
  if (!active) {
    el.btnProfileMenu.innerHTML = `<span class="profile-dot is-empty"></span><span class="profile-btn-label">Connect vault</span><span class="profile-caret">▾</span>`;
    el.btnProfileMenu.title = 'Connect an Agent Vault server';
    return;
  }
  const host = hostFromUrl(active.url);
  el.btnProfileMenu.innerHTML = `<span class="profile-dot"></span><span class="profile-btn-label">${escapeHtml(active.label)}</span><span class="profile-btn-host">${escapeHtml(host)}</span><span class="profile-caret">▾</span>`;
  el.btnProfileMenu.title = `${active.label} (${active.url})`;
}

export function closeProfileDropdown() {
  el.profileDropdown?.classList.add('hidden');
  el.btnProfileMenu?.setAttribute('aria-expanded', 'false');
}

function toggleProfileDropdown() {
  if (!el.profileDropdown) return;
  const willOpen = el.profileDropdown.classList.contains('hidden');
  if (willOpen) {
    renderProfileDropdown();
    el.profileDropdown.classList.remove('hidden');
    el.btnProfileMenu?.setAttribute('aria-expanded', 'true');
  } else {
    closeProfileDropdown();
  }
}

export function renderProfileDropdown() {
  if (!el.profileDropdown) return;
  const list = runtime.profiles?.profiles || [];
  const activeId = runtime.profiles?.active_profile_id;

  const itemsHtml = list.length
    ? list.map((p) => {
        const isActive = p.id === activeId || p.active;
        const authTag = p.auth_type === 'device' ? 'OAuth' : p.auth_type === 'pair' ? 'Paired' : 'Token';
        return `
          <button type="button" class="profile-menu-item${isActive ? ' active' : ''}" data-switch-id="${escapeHtml(p.id)}">
            <span class="profile-check">${isActive ? '●' : '○'}</span>
            <span class="profile-item-copy">
              <span class="profile-item-name">${escapeHtml(p.label)}</span>
              <span class="profile-item-url">${escapeHtml(hostFromUrl(p.url))} · ${authTag}</span>
            </span>
          </button>
        `;
      }).join('')
    : `<div class="profile-menu-empty">No vault profiles connected yet.</div>`;

  el.profileDropdown.innerHTML = `
    <div class="profile-menu-list">${itemsHtml}</div>
    <div class="profile-menu-sep"></div>
    <button type="button" class="profile-menu-action" data-action="connect">＋ Connect another vault…</button>
    ${list.length ? `<button type="button" class="profile-menu-action" data-action="manage">⚙ Manage connections</button>` : ''}
  `;

  el.profileDropdown.querySelectorAll('[data-switch-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.dataset.switchId;
      closeProfileDropdown();
      if (!targetId || targetId === activeId) return;
      runSafe('Switch vault failed', async () => {
        const res = await app.callServerTool({
          name: 'agent_vault_profile_switch',
          arguments: { profile_id: targetId },
        });
        if (res?.isError) throw new Error(res?.content?.[0]?.text || 'Switch failed');
        if (res?.structuredContent) setProfilesState(res.structuredContent);
        await _onProfileChanged();
        const active = getActiveProfile();
        showToast(active ? `Switched to ${active.label}` : 'Vault switched');
      });
    });
  });

  el.profileDropdown.querySelector('[data-action="connect"]')?.addEventListener('click', () => {
    closeProfileDropdown();
    openProfileModal('device');
  });
  el.profileDropdown.querySelector('[data-action="manage"]')?.addEventListener('click', () => {
    closeProfileDropdown();
    openProfileModal('manage');
  });
}

function setModalTab(tab) {
  _activeConnectTab = tab;
  if (tab !== 'device') stopDevicePolling();
  el.profileModal?.querySelectorAll('.pm-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.pmTab === tab);
  });
  el.profileModal?.querySelectorAll('.pm-pane').forEach((pane) => {
    pane.classList.toggle('hidden', pane.dataset.pmPane !== tab);
  });
  setModalStatus('');
  if (tab === 'manage') renderManageProfilesList();
}

function setModalStatus(msg, kind = 'info') {
  if (!el.pmStatus) return;
  if (!msg) {
    el.pmStatus.textContent = '';
    el.pmStatus.className = 'pm-status hidden';
    return;
  }
  el.pmStatus.textContent = msg;
  el.pmStatus.className = `pm-status is-${kind}`;
}

function resetDevicePanel() {
  stopDevicePolling();
  if (el.pmDevicePending) {
    el.pmDevicePending.classList.add('hidden');
    el.pmDevicePending.innerHTML = '';
  }
  if (el.pmDeviceStartBtn) {
    el.pmDeviceStartBtn.disabled = false;
    el.pmDeviceStartBtn.textContent = 'Start browser sign-in';
  }
}

export function openProfileModal(initialTab = 'device') {
  if (!el.profileModal) return;
  _pendingDeleteId = null;
  _editingProfileId = null;
  resetDevicePanel();
  const active = getActiveProfile();
  if (el.pmDeviceUrl && !el.pmDeviceUrl.value && active?.url) el.pmDeviceUrl.value = active.url;
  if (el.pmPairUrl && !el.pmPairUrl.value && active?.url) el.pmPairUrl.value = active.url;
  if (el.pmTokenUrl && !el.pmTokenUrl.value && active?.url) el.pmTokenUrl.value = active.url;
  setModalTab(initialTab);
  el.profileModal.classList.remove('hidden');
}

export function closeProfileModal() {
  stopDevicePolling();
  _pendingDeleteId = null;
  _editingProfileId = null;
  if (el.pmTokenValue) el.pmTokenValue.value = '';
  if (el.pmPairCode) el.pmPairCode.value = '';
  setModalStatus('');
  el.profileModal?.classList.add('hidden');
}

function openExternalLink(url) {
  let safeUrl = '';
  try {
    const parsed = new URL(String(url || '').trim());
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      safeUrl = parsed.href;
    }
  } catch {
    safeUrl = '';
  }
  if (!safeUrl) {
    showToast('Blocked unsafe verification URL', 'error');
    return;
  }
  if (typeof app.openLink === 'function') {
    Promise.resolve(app.openLink({ url: safeUrl })).catch(() => {
      window.open(safeUrl, '_blank', 'noopener,noreferrer');
    });
    return;
  }
  window.open(url, '_blank', 'noopener,noreferrer');
}

function scheduleNextDevicePoll(delaySec) {
  if (!_deviceFlowActive) return;
  if (Date.now() >= _deviceFlowActive.expiresAtMs) {
    setModalStatus('Device code expired. Start browser sign-in again.', 'error');
    resetDevicePanel();
    return;
  }
  _devicePollTimer = setTimeout(() => {
    runSafe('Device sign-in check failed', pollDeviceOnce);
  }, Math.max(1000, delaySec * 1000));
}

async function pollDeviceOnce() {
  const flow = _deviceFlowActive;
  if (!flow) return;
  const res = await app.callServerTool({
    name: 'agent_vault_profile_device_poll',
    arguments: {
      label: flow.label,
      url: flow.url,
      device_code: flow.device_code,
      client_id: flow.client_id,
    },
  });
  if (!_deviceFlowActive || _deviceFlowActive.device_code !== flow.device_code) return;
  if (res?.isError) {
    setModalStatus(res?.content?.[0]?.text || 'Device polling failed', 'error');
    resetDevicePanel();
    return;
  }
  const data = res?.structuredContent || {};
  if (data.status === 'approved') {
    stopDevicePolling();
    if (data.profiles) setProfilesState(data.profiles);
    closeProfileModal();
    await _onProfileChanged();
    showToast(`Connected to ${data.profile?.label || flow.label}`);
    return;
  }
  if (data.status === 'pending') {
    scheduleNextDevicePoll(flow.intervalSec);
    return;
  }
  if (data.status === 'slow_down') {
    flow.intervalSec = Math.min(30, flow.intervalSec + 5);
    scheduleNextDevicePoll(flow.intervalSec);
    return;
  }
  setModalStatus(data.error || `Sign-in ended (${data.status || 'unknown'}).`, 'error');
  resetDevicePanel();
}

async function handleDeviceStart(e) {
  e.preventDefault();
  const label = (el.pmDeviceLabel?.value || '').trim();
  const url = (el.pmDeviceUrl?.value || '').trim();
  if (!label || !url) {
    setModalStatus('Enter both a vault label and server URL.', 'error');
    return;
  }
  setModalStatus('');
  if (el.pmDeviceStartBtn) {
    el.pmDeviceStartBtn.disabled = true;
    el.pmDeviceStartBtn.textContent = 'Starting…';
  }
  try {
    const res = await app.callServerTool({
      name: 'agent_vault_profile_device_start',
      arguments: { label, url },
    });
    if (res?.isError) throw new Error(res?.content?.[0]?.text || 'Could not start sign-in');
    const data = res?.structuredContent || {};
    const verUrl = String(data.verification_uri_complete || data.verification_uri || `${url}/device`);
    const userCode = String(data.user_code || '');
    const intervalSec = Math.max(1, Number(data.interval || 5));
    const expiresIn = Math.max(30, Number(data.expires_in || 600));
    _deviceFlowActive = {
      label,
      url: String(data.url || url),
      device_code: String(data.device_code || ''),
      client_id: String(data.client_id || ''),
      intervalSec,
      expiresAtMs: Date.now() + expiresIn * 1000,
    };

    if (el.pmDevicePending) {
      el.pmDevicePending.classList.remove('hidden');
      el.pmDevicePending.innerHTML = `
        <div class="pm-device-box">
          <div class="pm-device-step">1. Open the approval link in your browser and sign in:</div>
          <input type="text" readonly class="pm-input pm-url-input" value="${escapeHtml(verUrl)}" aria-label="Approval URL" data-select-on-click="1" />
          <div class="pm-device-actions">
            <button type="button" class="action-btn pm-open-link" data-open-url="${escapeHtml(verUrl)}">Open browser ↗</button>
            <button type="button" class="action-btn" data-copy-url="${escapeHtml(verUrl)}">Copy link</button>
          </div>
          <div class="pm-device-step">2. Confirm this code:</div>
          <div class="pm-user-code-row">
            <code class="pm-user-code">${escapeHtml(userCode)}</code>
            <button type="button" class="action-btn" data-copy-code="${escapeHtml(userCode)}">Copy</button>
          </div>
          <div class="pm-device-wait">Waiting for approval… <button type="button" class="pm-link-btn" data-cancel-device="1">Cancel</button></div>
        </div>
      `;
      el.pmDevicePending.querySelector('[data-select-on-click]')?.addEventListener('click', (ev) => {
        ev.currentTarget.select();
      });
      el.pmDevicePending.querySelector('[data-open-url]')?.addEventListener('click', (ev) => {
        openExternalLink(ev.currentTarget.dataset.openUrl);
      });
      el.pmDevicePending.querySelector('[data-copy-url]')?.addEventListener('click', (ev) => {
        copyTextFallback(ev.currentTarget.dataset.copyUrl);
      });
      el.pmDevicePending.querySelector('[data-copy-code]')?.addEventListener('click', (ev) => {
        copyTextFallback(ev.currentTarget.dataset.copyCode);
      });
      el.pmDevicePending.querySelector('[data-cancel-device]')?.addEventListener('click', () => {
        resetDevicePanel();
        setModalStatus('Browser sign-in cancelled.', 'info');
      });
    }
    if (el.pmDeviceStartBtn) el.pmDeviceStartBtn.textContent = 'Waiting…';
    scheduleNextDevicePoll(intervalSec);
  } catch (err) {
    setModalStatus(err?.message || String(err), 'error');
    resetDevicePanel();
  }
}

async function handlePairSubmit(e) {
  e.preventDefault();
  const label = (el.pmPairLabel?.value || '').trim();
  const url = (el.pmPairUrl?.value || '').trim();
  const code = (el.pmPairCode?.value || '').trim();
  if (!label || !url || !code) {
    setModalStatus('Enter label, server URL, and pairing code.', 'error');
    return;
  }
  setModalStatus('Redeeming pairing code…', 'info');
  if (el.pmPairSubmitBtn) el.pmPairSubmitBtn.disabled = true;
  try {
    const res = await app.callServerTool({
      name: 'agent_vault_profile_pair',
      arguments: { label, url, code },
    });
    if (res?.isError) throw new Error(res?.content?.[0]?.text || 'Pairing failed');
    const data = res?.structuredContent || {};
    if (data.profiles) setProfilesState(data.profiles);
    closeProfileModal();
    await _onProfileChanged();
    showToast(`Paired ${data.profile?.label || label}`);
  } catch (err) {
    setModalStatus(err?.message || String(err), 'error');
  } finally {
    if (el.pmPairSubmitBtn) el.pmPairSubmitBtn.disabled = false;
  }
}

async function handleTokenSubmit(e) {
  e.preventDefault();
  const label = (el.pmTokenLabel?.value || '').trim();
  const url = (el.pmTokenUrl?.value || '').trim();
  const token = (el.pmTokenValue?.value || '').trim();
  if (!label || !url || !token) {
    setModalStatus('Enter label, server URL, and bearer token.', 'error');
    return;
  }
  setModalStatus('Verifying connection…', 'info');
  if (el.pmTokenSubmitBtn) el.pmTokenSubmitBtn.disabled = true;
  try {
    const res = await app.callServerTool({
      name: 'agent_vault_profile_add_token',
      arguments: { label, url, token },
    });
    if (res?.isError) throw new Error(res?.content?.[0]?.text || 'Connection verification failed');
    const data = res?.structuredContent || {};
    if (data.profiles) setProfilesState(data.profiles);
    closeProfileModal();
    await _onProfileChanged();
    showToast(`Connected to ${data.profile?.label || label}`);
  } catch (err) {
    setModalStatus(err?.message || String(err), 'error');
  } finally {
    if (el.pmTokenSubmitBtn) el.pmTokenSubmitBtn.disabled = false;
  }
}

export function renderManageProfilesList() {
  if (!el.pmManageList) return;
  const list = runtime.profiles?.profiles || [];
  if (!list.length) {
    el.pmManageList.innerHTML = `<div class="profile-menu-empty">No vault connections saved yet.</div>`;
    return;
  }
  const activeId = runtime.profiles?.active_profile_id;
  el.pmManageList.innerHTML = list.map((p) => {
    const isActive = p.id === activeId || p.active;
    const isEditing = _editingProfileId === p.id;
    const isDeleting = _pendingDeleteId === p.id;
    const authLabel = p.auth_type === 'device' ? 'OAuth Device' : p.auth_type === 'pair' ? 'Pairing' : 'API Token';
    if (isEditing) {
      return `
        <div class="pm-manage-row">
          <input type="text" class="pm-input pm-rename-input" data-rename-input="${escapeHtml(p.id)}" value="${escapeHtml(p.label)}" maxlength="64" />
          <div class="pm-manage-btns">
            <button type="button" class="action-btn" data-save-rename="${escapeHtml(p.id)}">Save</button>
            <button type="button" class="action-btn" data-cancel-rename="1">Cancel</button>
          </div>
        </div>
      `;
    }
    return `
      <div class="pm-manage-row${isActive ? ' is-active' : ''}">
        <div class="pm-manage-info">
          <div class="pm-manage-title">${escapeHtml(p.label)} ${isActive ? '<span class="pm-badge">Active</span>' : ''}</div>
          <div class="pm-manage-sub">${escapeHtml(p.url)} · ${authLabel}</div>
        </div>
        <div class="pm-manage-btns">
          ${!isActive ? `<button type="button" class="action-btn" data-mgr-switch="${escapeHtml(p.id)}">Use</button>` : ''}
          <button type="button" class="action-btn" data-mgr-rename="${escapeHtml(p.id)}">Rename</button>
          ${isDeleting
            ? `<button type="button" class="action-btn is-danger" data-mgr-confirm-del="${escapeHtml(p.id)}">Confirm remove</button><button type="button" class="action-btn" data-mgr-cancel-del="1">Cancel</button>`
            : `<button type="button" class="action-btn" data-mgr-del="${escapeHtml(p.id)}">Remove</button>`}
        </div>
      </div>
    `;
  }).join('');

  el.pmManageList.querySelectorAll('[data-mgr-switch]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Switch failed', async () => {
      const res = await app.callServerTool({
        name: 'agent_vault_profile_switch',
        arguments: { profile_id: btn.dataset.mgrSwitch },
      });
      if (res?.isError) throw new Error(res?.content?.[0]?.text || 'Switch failed');
      if (res?.structuredContent) setProfilesState(res.structuredContent);
      closeProfileModal();
      await _onProfileChanged();
    }));
  });
  el.pmManageList.querySelectorAll('[data-mgr-rename]').forEach((btn) => {
    btn.addEventListener('click', () => {
      _pendingDeleteId = null;
      _editingProfileId = btn.dataset.mgrRename;
      renderManageProfilesList();
    });
  });
  el.pmManageList.querySelector('[data-cancel-rename]')?.addEventListener('click', () => {
    _editingProfileId = null;
    renderManageProfilesList();
  });
  el.pmManageList.querySelectorAll('[data-save-rename]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Rename failed', async () => {
      const pid = btn.dataset.saveRename;
      const input = el.pmManageList.querySelector(`[data-rename-input="${CSS.escape(pid)}"]`);
      const nextLabel = (input?.value || '').trim();
      if (!nextLabel) {
        setModalStatus('Label cannot be empty.', 'error');
        return;
      }
      const res = await app.callServerTool({
        name: 'agent_vault_profile_rename',
        arguments: { profile_id: pid, label: nextLabel },
      });
      if (res?.isError) throw new Error(res?.content?.[0]?.text || 'Rename failed');
      _editingProfileId = null;
      if (res?.structuredContent) setProfilesState(res.structuredContent);
      showToast('Profile renamed');
    }));
  });
  el.pmManageList.querySelectorAll('[data-mgr-del]').forEach((btn) => {
    btn.addEventListener('click', () => {
      _editingProfileId = null;
      _pendingDeleteId = btn.dataset.mgrDel;
      renderManageProfilesList();
    });
  });
  el.pmManageList.querySelector('[data-mgr-cancel-del]')?.addEventListener('click', () => {
    _pendingDeleteId = null;
    renderManageProfilesList();
  });
  el.pmManageList.querySelectorAll('[data-mgr-confirm-del]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Remove failed', async () => {
      const res = await app.callServerTool({
        name: 'agent_vault_profile_delete',
        arguments: { profile_id: btn.dataset.mgrConfirmDel },
      });
      if (res?.isError) throw new Error(res?.content?.[0]?.text || 'Remove failed');
      _pendingDeleteId = null;
      const data = res?.structuredContent || {};
      if (data.profiles) setProfilesState(data.profiles);
      if (data.was_active) await _onProfileChanged();
      showToast('Connection removed');
    }));
  });
}

export function bindProfilesEvents() {
  el.btnProfileMenu?.addEventListener('click', (ev) => {
    ev.stopPropagation();
    toggleProfileDropdown();
  });
  document.addEventListener('click', (ev) => {
    if (!el.profileSwitcher?.contains(ev.target)) {
      closeProfileDropdown();
    }
  });
  el.btnProfileModalClose?.addEventListener('click', closeProfileModal);
  el.profileModal?.addEventListener('click', (ev) => {
    if (ev.target === el.profileModal) closeProfileModal();
  });
  el.profileModal?.querySelectorAll('.pm-tab').forEach((btn) => {
    btn.addEventListener('click', () => setModalTab(btn.dataset.pmTab));
  });
  el.pmDeviceForm?.addEventListener('submit', (ev) => runSafe('Device sign-in failed', () => handleDeviceStart(ev)));
  el.pmPairForm?.addEventListener('submit', (ev) => runSafe('Pairing failed', () => handlePairSubmit(ev)));
  el.pmTokenForm?.addEventListener('submit', (ev) => runSafe('Token connection failed', () => handleTokenSubmit(ev)));
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      if (el.profileModal && !el.profileModal.classList.contains('hidden')) closeProfileModal();
      closeProfileDropdown();
    }
  });
}
