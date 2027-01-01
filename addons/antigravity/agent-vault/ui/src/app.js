import {
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';
import {
  app,
  clearCaches,
  el,
  renderAuthErrorNotice,
  renderUnconfiguredNotice,
  runSafe,
  runtime,
  showToast,
  state,
  updateBadges,
} from './state.js';
import { escapeHtml } from './utils.js';
import {
  configureMemoryView,
  fetchMemoryList,
  openMemory,
  renderMemoryFilters,
  renderMemoryList,
  renderMemoryTagsRibbon,
} from './memoryView.js';
import {
  closeAssetDetail,
  configureAssetsView,
  fetchAssetList,
  openAssetEntry,
  renderAssetFilters,
  renderAssetGrid,
  renderAssetKindRibbon,
  renderAssetTagRibbon,
} from './assetsView.js';
import {
  configureConstellation,
  constState,
  drawConstellation,
  openConstellation,
  startConstellationOrbit,
  stopConstellationOrbit,
} from './constellation3d.js';
import {
  bindProfilesEvents,
  configureProfilesView,
  getActiveProfile,
  openProfileModal,
  setProfilesState,
} from './profilesView.js';

export const UI_VERSION = '0.3.0';

let searchDebounce = null;

function syncFilterVisibility() {
  el.tabs.forEach((b) => b.classList.toggle('active', b.dataset.tab === runtime.activeTab));
  el.filtersMemory.classList.toggle('hidden', runtime.activeTab !== 'memory');
  el.filtersAssets.classList.toggle('hidden', runtime.activeTab !== 'assets');
  const isConst = runtime.activeTab === 'memory' && state.memory.viewMode === 'constellation';
  el.btnMemIncludeHistory?.classList.toggle('active', state.memory.includeHistory);
  el.btnMemHidePrivate?.classList.toggle('active', state.memory.hidePrivate);
  el.btnMemConstellation?.classList.toggle('active', isConst);

  const isAssets = runtime.activeTab === 'assets';
  el.splitView.classList.toggle('hidden', isAssets || isConst);
  el.galleryView.classList.toggle('hidden', !isAssets);
  el.constellationView?.classList.toggle('hidden', !isConst);

  renderMemoryTagsRibbon();
  renderAssetKindRibbon();
  renderAssetTagRibbon();

  if (runtime.activeTab === 'memory') {
    el.searchInput.placeholder = 'Search memories (hybrid vector + FTS)…';
    el.searchInput.value = state.memory.query;
  } else {
    el.searchInput.placeholder = 'Search assets (images, video, audio, docs, code, archives)…';
    el.searchInput.value = state.assets.query;
  }
}

async function crossFilterTagToAssets(tag) {
  state.assets.tag = tag;
  state.assets.selectedUid = null;
  runtime.activeTab = 'assets';
  state.memory.viewMode = 'list';
  stopConstellationOrbit();
  closeAssetDetail();
  syncFilterVisibility();
  await fetchAssetList();
}

async function crossFilterTagToMemory(tag) {
  state.memory.tag = tag;
  runtime.activeTab = 'memory';
  state.memory.viewMode = 'list';
  stopConstellationOrbit();
  syncFilterVisibility();
  await fetchMemoryList(true);
}

async function jumpToAsset(uid) {
  runtime.activeTab = 'assets';
  state.memory.viewMode = 'list';
  stopConstellationOrbit();
  syncFilterVisibility();
  renderAssetFilters();
  await openAssetEntry(uid);
}

async function jumpToMemory(uid) {
  runtime.activeTab = 'memory';
  state.memory.viewMode = 'list';
  stopConstellationOrbit();
  syncFilterVisibility();
  renderMemoryFilters();
  renderMemoryList();
  await openMemory(uid);
}

configureMemoryView({
  syncFilterVisibility,
  stopConstellationOrbit,
  openConstellation,
  crossFilterTagToAssets,
  jumpToAsset,
});

configureAssetsView({
  crossFilterTagToMemory,
  jumpToMemory,
});

configureConstellation({
  syncFilterVisibility,
  openMemory,
});

function resetVaultViewState() {
  state.memory.scope = 'all';
  state.memory.tag = '';
  state.memory.query = '';
  state.memory.items = [];
  state.memory.offset = 0;
  state.memory.hasMore = false;
  state.memory.totalAvailable = 0;
  state.memory.scopes = [];
  state.memory.topTags = [];
  state.memory.selectedUid = null;
  state.memory.detail = null;
  state.memory.graph = null;
  state.memory.viewMode = 'list';
  state.assets.collection = 'all';
  state.assets.kind = 'all';
  state.assets.tag = '';
  state.assets.query = '';
  state.assets.items = [];
  state.assets.offset = 0;
  state.assets.hasMore = false;
  state.assets.totalAvailable = 0;
  state.assets.collections = [];
  state.assets.kinds = [];
  state.assets.selectedUid = null;
  state.assets.detail = null;
  state.assets.activeMediaIdx = 0;
  stopConstellationOrbit();
  closeAssetDetail();
  clearCaches();
}

configureProfilesView({
  onProfileChanged: async () => {
    resetVaultViewState();
    await bootstrap(true);
  },
});

bindProfilesEvents();

function isAuthErrorMessage(msg) {
  const s = String(msg || '').toLowerCase();
  return s.includes('401') || s.includes('authentication failed') || s.includes('unauthorized');
}

function openReconnectModal() {
  const active = getActiveProfile();
  if (active) {
    if (el.pmDeviceLabel) el.pmDeviceLabel.value = active.label || '';
    if (el.pmDeviceUrl) el.pmDeviceUrl.value = active.url || '';
    if (el.pmPairLabel) el.pmPairLabel.value = active.label || '';
    if (el.pmPairUrl) el.pmPairUrl.value = active.url || '';
    if (el.pmTokenLabel) el.pmTokenLabel.value = active.label || '';
    if (el.pmTokenUrl) el.pmTokenUrl.value = active.url || '';
  }
  openProfileModal('device');
}

async function switchTab(tab) {
  runtime.activeTab = tab;
  if (tab !== 'memory') {
    state.memory.viewMode = 'list';
    stopConstellationOrbit();
  }
  el.splitView.classList.remove('showing-detail');
  syncFilterVisibility();
  if (!runtime.configured) {
    renderUnconfiguredNotice(runtime.configError, () => openProfileModal('device'));
    return;
  }
  if (isAuthErrorMessage(runtime.configError) && !state.memory.items.length && !state.assets.items.length) {
    const active = getActiveProfile();
    renderAuthErrorNotice(runtime.configError, openReconnectModal, active?.label || '');
    return;
  }
  if (tab === 'memory') {
    renderMemoryFilters();
    renderMemoryList();
    if (state.memory.viewMode === 'constellation') await openConstellation();
    else if (state.memory.selectedUid) await openMemory(state.memory.selectedUid);
    else if (state.memory.items.length) await openMemory(state.memory.items[0].uid);
  } else if (tab === 'assets') {
    renderAssetFilters();
    if (state.assets.selectedUid) await openAssetEntry(state.assets.selectedUid);
    else {
      closeAssetDetail();
      renderAssetGrid();
    }
  }
}

function targetTabFrom(tab) {
  return ['memory', 'assets'].includes(tab) ? tab : runtime.activeTab;
}

async function hydrateFromPayload(data) {
  if (!data) return;
  if (data.profiles) setProfilesState(data.profiles);
  runtime.configured = data.configured !== false;
  runtime.needsOnboarding = Boolean(data.needs_onboarding);
  runtime.configError = data.error || '';
  runtime.overview = data.overview || runtime.overview;
  updateBadges();

  if (data.memory) {
    const incoming = data.memory.memories || [];
    state.memory.items = incoming;
    state.memory.offset = incoming.length;
    state.memory.hasMore = Boolean(data.memory.has_more);
    state.memory.totalAvailable = data.memory.total_available ?? data.memory.total ?? incoming.length;
    state.memory.scopes = data.memory.scopes || [];
    state.memory.topTags = data.memory.top_tags || [];
  }
  if (data.assets) {
    const incoming = data.assets.entries || [];
    state.assets.items = incoming;
    state.assets.offset = incoming.length;
    state.assets.hasMore = Boolean(data.assets.has_more);
    state.assets.totalAvailable = data.assets.total ?? incoming.length;
    state.assets.collections = data.assets.collections || [];
    state.assets.kinds = data.assets.kinds || [];
  }
  const targetTab = targetTabFrom(data.tab);
  if (data.collection) state.assets.collection = data.collection;
  if (data.kind) state.assets.kind = data.kind;
  if (data.tag) state[targetTab].tag = data.tag;
  if (data.query) state[targetTab].query = data.query;
  if (data.uid) state[targetTab].selectedUid = data.uid;
  await switchTab(targetTab);
  if (runtime.configured && runtime.configError) showToast(runtime.configError);
}

async function bootstrap(clearClientCaches = true) {
  if (clearClientCaches) {
    clearCaches();
  }
  const res = await app.callServerTool({
    name: 'agent_vault_bootstrap',
    arguments: {
      tab: runtime.activeTab,
      collection: state.assets.collection,
      kind: state.assets.kind,
      tag: state[runtime.activeTab].tag || '',
      include_superseded: state.memory.includeHistory,
    },
  });
  if (res?.structuredContent) await hydrateFromPayload(res.structuredContent);
}

// ============================================================================
// UI EVENT LISTENERS (all async handlers guarded with runSafe + showToast)
// ============================================================================

el.tabs.forEach((btn) => btn.addEventListener('click', () => runSafe('Tab switch failed', () => switchTab(btn.dataset.tab))));
el.btnRefresh.addEventListener('click', () => runSafe('Refresh failed', async () => {
  await bootstrap(true);
  showToast('Vault refreshed');
}));
el.btnMobileBack.addEventListener('click', () => el.splitView.classList.remove('showing-detail'));
el.btnGalleryBack.addEventListener('click', closeAssetDetail);

el.searchInput.addEventListener('input', () => {
  clearTimeout(searchDebounce);
  const val = el.searchInput.value;
  searchDebounce = setTimeout(() => {
    state[runtime.activeTab].query = val;
    if (runtime.activeTab === 'memory') {
      runSafe('Search failed', () => fetchMemoryList(true));
    } else {
      closeAssetDetail();
      runSafe('Search failed', () => fetchAssetList());
    }
  }, 180);
});

el.memScope.addEventListener('change', () => runSafe('Scope filter failed', () => {
  state.memory.scope = el.memScope.value;
  return fetchMemoryList(true);
}));
el.btnMemIncludeHistory?.addEventListener('click', () => runSafe('History filter failed', () => {
  state.memory.includeHistory = !state.memory.includeHistory;
  syncFilterVisibility();
  return fetchMemoryList(true);
}));
el.btnMemHidePrivate?.addEventListener('click', () => runSafe('Privacy toggle failed', () => {
  state.memory.hidePrivate = !state.memory.hidePrivate;
  syncFilterVisibility();
  renderMemoryList();
  if (state.memory.viewMode === 'constellation') return openConstellation();
  return undefined;
}));
el.btnMemConstellation?.addEventListener('click', () => {
  if (state.memory.viewMode === 'constellation') {
    state.memory.viewMode = 'list';
    stopConstellationOrbit();
    syncFilterVisibility();
  } else {
    runSafe('Constellation failed', () => openConstellation());
  }
});
el.btnConstellationBack?.addEventListener('click', () => {
  state.memory.viewMode = 'list';
  stopConstellationOrbit();
  syncFilterVisibility();
});
el.btnConstAuto?.addEventListener('click', () => {
  constState.autoRotate = !constState.autoRotate;
  el.btnConstAuto?.classList.toggle('active', constState.autoRotate);
  if (constState.autoRotate) startConstellationOrbit();
  else stopConstellationOrbit();
});
el.btnConstZoomIn?.addEventListener('click', () => {
  constState.camDist = Math.max(220, constState.camDist * 0.84);
  drawConstellation();
});
el.btnConstZoomOut?.addEventListener('click', () => {
  constState.camDist = Math.min(1150, constState.camDist * 1.18);
  drawConstellation();
});
el.btnConstReset?.addEventListener('click', () => {
  constState.yaw = 0.45;
  constState.pitch = 0.25;
  constState.camDist = 560;
  constState.panX = 0;
  constState.panY = 0;
  drawConstellation();
});

el.btnBlurPrivate.addEventListener('click', () => {
  runtime.blurPrivate = !runtime.blurPrivate;
  el.btnBlurPrivate.classList.toggle('active', runtime.blurPrivate);
  el.galleryView.classList.toggle('blur-private', runtime.blurPrivate);
});

// ============================================================================
// MCP APPS SDK HANDLERS (BEFORE connect())
// ============================================================================

function applyTheme(ctx) {
  if (!ctx) return;
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
}

app.ontoolinput = () => {
  if (!runtime.overview) el.listMeta.textContent = 'Opening Agent Vault…';
};
app.ontoolresult = (result) => {
  if (result?.structuredContent) {
    runSafe('Hydration failed', () => hydrateFromPayload(result.structuredContent));
  }
};
app.onhostcontextchanged = (ctx) => applyTheme(ctx);

async function boot() {
  try {
    await app.connect();
    runtime.hostCaps = app.getHostCapabilities() || {};
    applyTheme(app.getHostContext());
    if (!runtime.overview) await bootstrap(false);
  } catch (err) {
    el.readerContent.innerHTML = `<div class="reader-empty"><p>MCP App connection error: ${escapeHtml(err?.message || err)}</p></div>`;
    showToast(`Connection error: ${err?.message || err}`);
  }
}

boot();
