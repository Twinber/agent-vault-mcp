import { App } from '@modelcontextprotocol/ext-apps';
import { BoundedMap, escapeHtml } from './utils.js';

export const APP_VERSION = '0.4.2';
export const app = new App({ name: 'Agent Vault', version: APP_VERSION }, {});

export const thumbCache = new BoundedMap(200);
export const fullMediaCache = new BoundedMap(30);
export const textPreviewCache = new BoundedMap(40);

export const runtime = {
  hostCaps: {},
  activeTab: 'memory', // 'memory' | 'assets'
  overview: null,
  configured: true,
  needsOnboarding: false,
  configError: '',
  profiles: { active_profile_id: null, profiles: [] },
  thumbLoadGen: 0,
  thumbObserver: null,
  thumbQueue: new Set(),
  thumbFlushTimer: null,
  toastTimer: null,
};

export const state = {
  memory: {
    scope: 'all',
    tag: '',
    query: '',
    includeHistory: false,
    viewMode: 'list', // 'list' | 'constellation'
    degraded: null,
    graph: null,
    items: [],
    offset: 0,
    hasMore: false,
    totalAvailable: 0,
    scopes: [],
    topTags: [],
    selectedUid: null,
    detail: null,
    loadingMore: false,
  },
  assets: {
    kind: 'all',
    tag: '',
    query: '',
    degraded: null,
    items: [],
    offset: 0,
    hasMore: false,
    totalAvailable: 0,
    kinds: [],
    topTags: [],
    selectedUid: null,
    detail: null,
    activeMediaIdx: 0,
    loadingMore: false,
  },
};

export const el = {
  tabs: document.querySelectorAll('.tab-btn'),
  badgeMemory: document.getElementById('badge-memory'),
  badgeAssets: document.getElementById('badge-assets'),
  btnTaxonomy: document.getElementById('btn-taxonomy'),
  btnRefresh: document.getElementById('btn-refresh'),
  taxonomyModal: document.getElementById('taxonomy-modal'),
  btnTaxonomyClose: document.getElementById('btn-taxonomy-close'),
  taxStatus: document.getElementById('tax-status'),
  taxScopeForm: document.getElementById('tax-scope-form'),
  taxScopeName: document.getElementById('tax-scope-name'),
  taxScopeDesc: document.getElementById('tax-scope-desc'),
  taxScopeSubmit: document.getElementById('tax-scope-submit'),
  taxScopesList: document.getElementById('tax-scopes-list'),
  taxTagForm: document.getElementById('tax-tag-form'),
  taxTagName: document.getElementById('tax-tag-name'),
  taxTagDesc: document.getElementById('tax-tag-desc'),
  taxTagSubmit: document.getElementById('tax-tag-submit'),
  taxTagsList: document.getElementById('tax-tags-list'),
  profileSwitcher: document.getElementById('profile-switcher'),
  btnProfileMenu: document.getElementById('btn-profile-menu'),
  profileDropdown: document.getElementById('profile-dropdown'),
  profileModal: document.getElementById('profile-modal'),
  btnProfileModalClose: document.getElementById('btn-profile-modal-close'),
  pmStatus: document.getElementById('pm-status'),
  pmDeviceForm: document.getElementById('pm-device-form'),
  pmDeviceLabel: document.getElementById('pm-device-label'),
  pmDeviceUrl: document.getElementById('pm-device-url'),
  pmDeviceStartBtn: document.getElementById('pm-device-start-btn'),
  pmDevicePending: document.getElementById('pm-device-pending'),
  pmPairForm: document.getElementById('pm-pair-form'),
  pmPairLabel: document.getElementById('pm-pair-label'),
  pmPairUrl: document.getElementById('pm-pair-url'),
  pmPairCode: document.getElementById('pm-pair-code'),
  pmPairSubmitBtn: document.getElementById('pm-pair-submit-btn'),
  pmTokenForm: document.getElementById('pm-token-form'),
  pmTokenLabel: document.getElementById('pm-token-label'),
  pmTokenUrl: document.getElementById('pm-token-url'),
  pmTokenValue: document.getElementById('pm-token-value'),
  pmTokenSubmitBtn: document.getElementById('pm-token-submit-btn'),
  pmManageList: document.getElementById('pm-manage-list'),
  searchInput: document.getElementById('search-input'),
  filtersMemory: document.getElementById('filters-memory'),
  memScope: document.getElementById('mem-scope'),
  btnMemIncludeHistory: document.getElementById('btn-mem-include-history'),
  btnMemConstellation: document.getElementById('btn-mem-constellation'),
  memoryTagsRibbon: document.getElementById('memory-tags-ribbon'),
  assetKindRibbon: document.getElementById('asset-kind-ribbon'),
  assetTagRibbon: document.getElementById('asset-tag-ribbon'),
  splitView: document.getElementById('split-view'),
  listMeta: document.getElementById('list-meta'),
  itemsList: document.getElementById('items-list'),
  btnMobileBack: document.getElementById('btn-mobile-back'),
  readerContent: document.getElementById('reader-content'),
  galleryView: document.getElementById('gallery-view'),
  galleryGridPanel: document.getElementById('gallery-grid-panel'),
  galleryMeta: document.getElementById('gallery-meta'),
  galleryGrid: document.getElementById('gallery-grid'),
  galleryDetailPanel: document.getElementById('gallery-detail-panel'),
  btnGalleryBack: document.getElementById('btn-gallery-back'),
  galleryDetailBody: document.getElementById('gallery-detail-body'),
  constellationView: document.getElementById('constellation-view'),
  btnConstellationBack: document.getElementById('btn-constellation-back'),
  constellationMeta: document.getElementById('constellation-meta'),
  constellationLegend: document.getElementById('constellation-legend'),
  constellationStage: document.getElementById('constellation-stage'),
  constellationCanvas: document.getElementById('constellation-canvas'),
  constellationTooltip: document.getElementById('constellation-tooltip'),
  constellationCard: document.getElementById('constellation-card'),
  btnConstAuto: document.getElementById('btn-const-auto'),
  btnConstZoomIn: document.getElementById('btn-const-zoom-in'),
  btnConstZoomOut: document.getElementById('btn-const-zoom-out'),
  btnConstReset: document.getElementById('btn-const-reset'),
  toast: document.getElementById('toast'),
};

export function clearCaches() {
  thumbCache.clear();
  fullMediaCache.clear();
  textPreviewCache.clear();
  state.memory.graph = null;
}

export function showToast(msg) {
  if (!el.toast) return;
  el.toast.textContent = String(msg ?? '');
  el.toast.classList.remove('hidden');
  clearTimeout(runtime.toastTimer);
  runtime.toastTimer = setTimeout(() => el.toast.classList.add('hidden'), 2600);
}

export function runSafe(label, fn) {
  Promise.resolve()
    .then(fn)
    .catch((err) => {
      showToast(`${label}: ${err?.message || err}`);
    });
}

function execCopyFallback(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '0';
  ta.style.left = '-9999px';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  let ok = false;
  try {
    ok = Boolean(document.execCommand('copy'));
  } catch {
    ok = false;
  }
  ta.remove();
  showToast(ok ? 'Copied to clipboard' : 'Select the text and press Ctrl+C');
}

export function copyTextFallback(text) {
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(text)
      .then(() => showToast('Copied to clipboard'))
      .catch(() => execCopyFallback(text));
    return;
  }
  execCopyFallback(text);
}

export function updateBadges() {
  if (!runtime.overview) return;
  el.badgeMemory.textContent = String(runtime.overview.memory?.total ?? 0);
  el.badgeAssets.textContent = String(runtime.overview.assets?.total ?? 0);
}

let _defaultConnectHandler = null;
export function setDefaultConnectHandler(fn) {
  _defaultConnectHandler = typeof fn === 'function' ? fn : null;
}

export function renderUnconfiguredNotice(msg, onConnect) {
  const handler = typeof onConnect === 'function' ? onConnect : _defaultConnectHandler;
  const html = `
    <div class="reader-empty">
      <div class="empty-glyph">🔌</div>
      <p><strong>Welcome to Agent Vault</strong></p>
      <p style="max-width:440px;line-height:1.5;opacity:0.85">${escapeHtml(msg || 'Connect your first self-hosted Agent Vault server via browser sign-in, pairing code, or API token.')}</p>
      <button type="button" class="pm-primary-btn onboarding-cta" data-open-connect="1">Connect a Vault</button>
    </div>
  `;
  el.listMeta.textContent = 'No vault connected';
  el.itemsList.innerHTML = '';
  el.readerContent.innerHTML = html;
  el.galleryMeta.textContent = 'No vault connected';
  el.galleryGrid.innerHTML = html;
  if (typeof handler === 'function') {
    el.readerContent.querySelector('[data-open-connect]')?.addEventListener('click', handler);
    el.galleryGrid.querySelector('[data-open-connect]')?.addEventListener('click', handler);
  }
}

export function renderAuthErrorNotice(msg, onReconnect, profileLabel = '') {
  const title = profileLabel
    ? `Session expired for ${profileLabel}`
    : 'Session expired / Authentication failed';
  const html = `
    <div class="reader-empty">
      <div class="empty-glyph">🔑</div>
      <p><strong>${escapeHtml(title)}</strong></p>
      <p style="max-width:440px;line-height:1.5;opacity:0.85">${escapeHtml(msg || 'Authentication failed (HTTP 401). Reconnect this vault profile to continue.')}</p>
      <button type="button" class="pm-primary-btn onboarding-cta" data-reconnect-vault="1">Reconnect vault</button>
    </div>
  `;
  el.listMeta.textContent = 'Session expired';
  el.itemsList.innerHTML = '';
  el.readerContent.innerHTML = html;
  el.galleryMeta.textContent = 'Session expired';
  el.galleryGrid.innerHTML = html;
  if (typeof onReconnect === 'function') {
    el.readerContent.querySelector('[data-reconnect-vault]')?.addEventListener('click', onReconnect);
    el.galleryGrid.querySelector('[data-reconnect-vault]')?.addEventListener('click', onReconnect);
  }
}
