import { App } from '@modelcontextprotocol/ext-apps';
import { BoundedMap, escapeHtml } from './utils.js';

export const APP_VERSION = '0.2.3';
export const app = new App({ name: 'Agent Vault', version: APP_VERSION }, {});

export const thumbCache = new BoundedMap(200);
export const fullMediaCache = new BoundedMap(30);
export const textPreviewCache = new BoundedMap(40);

export const runtime = {
  hostCaps: {},
  activeTab: 'memory', // 'memory' | 'assets'
  overview: null,
  configured: true,
  configError: '',
  blurPrivate: false,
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
    hidePrivate: false,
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
    collection: 'all',
    kind: 'all',
    tag: '',
    query: '',
    degraded: null,
    items: [],
    offset: 0,
    hasMore: false,
    totalAvailable: 0,
    collections: [],
    kinds: [],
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
  btnRefresh: document.getElementById('btn-refresh'),
  searchInput: document.getElementById('search-input'),
  filtersMemory: document.getElementById('filters-memory'),
  filtersAssets: document.getElementById('filters-assets'),
  memScope: document.getElementById('mem-scope'),
  btnMemIncludeHistory: document.getElementById('btn-mem-include-history'),
  btnMemHidePrivate: document.getElementById('btn-mem-hide-private'),
  btnMemConstellation: document.getElementById('btn-mem-constellation'),
  memoryTagsRibbon: document.getElementById('memory-tags-ribbon'),
  assetColSeg: document.getElementById('asset-col-seg'),
  btnBlurPrivate: document.getElementById('btn-blur-private'),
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

export function copyTextFallback(text) {
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(text)
      .then(() => showToast('Copied to clipboard'))
      .catch(() => showToast('Copy unavailable'));
    return;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand('copy');
    showToast('Copied to clipboard');
  } catch {
    showToast('Copy unavailable');
  }
  ta.remove();
}

export function updateBadges() {
  if (!runtime.overview) return;
  el.badgeMemory.textContent = String(runtime.overview.memory?.total ?? 0);
  el.badgeAssets.textContent = String(runtime.overview.assets?.total ?? 0);
}

export function renderUnconfiguredNotice(msg) {
  const html = `
    <div class="reader-empty">
      <div class="empty-glyph">🔌</div>
      <p><strong>Agent Vault is not connected yet</strong></p>
      <p style="max-width:440px;line-height:1.5;opacity:0.85">${escapeHtml(msg || 'Open the plugin settings and configure AGENT_VAULT_URL and AGENT_VAULT_TOKEN.')}</p>
    </div>
  `;
  el.listMeta.textContent = 'Not configured';
  el.itemsList.innerHTML = '';
  el.readerContent.innerHTML = html;
  el.galleryMeta.textContent = 'Not configured';
  el.galleryGrid.innerHTML = html;
}
