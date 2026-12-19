import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

const app = new App({ name: 'Agent Vault', version: '0.1.0' }, {});

let hostCaps = {};
let activeTab = 'memory'; // 'memory' | 'assets'
let overview = null;
let configured = true;
let configError = '';
let mediaOrigin = '';
let mediaToken = '';
let blurPrivate = false;
const thumbCache = new Map();
const fullMediaCache = new Map();
let thumbLoadGen = 0;

const state = {
  memory: {
    scope: 'all',
    query: '',
    hidePrivate: false,
    viewMode: 'list', // 'list' | 'constellation'
    degraded: null,
    graph: null,
    items: [],
    scopes: [],
    selectedUid: null,
    detail: null,
  },
  assets: {
    collection: 'all',
    query: '',
    degraded: null,
    items: [],
    collections: [],
    selectedUid: null,
    detail: null,
    activeMediaIdx: 0,
  },
};

let searchDebounce = null;
let toastTimer = null;

const el = {
  tabs: document.querySelectorAll('.tab-btn'),
  badgeMemory: document.getElementById('badge-memory'),
  badgeAssets: document.getElementById('badge-assets'),
  btnRefresh: document.getElementById('btn-refresh'),
  searchInput: document.getElementById('search-input'),
  filtersMemory: document.getElementById('filters-memory'),
  filtersAssets: document.getElementById('filters-assets'),
  memScope: document.getElementById('mem-scope'),
  btnMemHidePrivate: document.getElementById('btn-mem-hide-private'),
  btnMemConstellation: document.getElementById('btn-mem-constellation'),
  assetColSeg: document.getElementById('asset-col-seg'),
  btnBlurPrivate: document.getElementById('btn-blur-private'),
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
  galleryDetailNav: document.getElementById('gallery-detail-nav'),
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

function showToast(msg) {
  el.toast.textContent = msg;
  el.toast.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.toast.classList.add('hidden'), 2600);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatDate(iso) {
  if (!iso) return '';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso).slice(0, 10);
    return d.toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' });
  } catch {
    return String(iso).slice(0, 10);
  }
}

function renderMarkdown(md) {
  const src = String(md || '').replace(/\r\n/g, '\n');
  const lines = src.split('\n');
  let html = '';
  let inCode = false;
  let codeBuf = [];
  let inList = false;
  let paraBuf = [];

  const flushPara = () => {
    if (!paraBuf.length) return;
    html += `<p>${inlineMd(paraBuf.join('<br>'))}</p>`;
    paraBuf = [];
  };
  const flushList = () => {
    if (!inList) return;
    html += '</ul>';
    inList = false;
  };
  function inlineMd(text) {
    let s = escapeHtml(text);
    s = s.replace(/`([^`]+)`/g, '<code>$1</code>');
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/\*([^*]+)\*/g, '<em>$1</em>');
    s = s.replace(/_([^_]+)_/g, '<em>$1</em>');
    return s;
  }

  for (const line of lines) {
    if (line.trim().startsWith('```')) {
      flushPara(); flushList();
      if (!inCode) { inCode = true; codeBuf = []; }
      else { html += `<pre><code>${escapeHtml(codeBuf.join('\n'))}</code></pre>`; inCode = false; }
      continue;
    }
    if (inCode) { codeBuf.push(line); continue; }
    const trimmed = line.trim();
    if (!trimmed) { flushPara(); flushList(); continue; }
    if (/^---+$/.test(trimmed)) { flushPara(); flushList(); html += '<hr />'; continue; }
    const hMatch = trimmed.match(/^(#{1,3})\s+(.+)$/);
    if (hMatch) { flushPara(); flushList(); html += `<h${hMatch[1].length}>${inlineMd(hMatch[2])}</h${hMatch[1].length}>`; continue; }
    if (trimmed.startsWith('>')) { flushPara(); flushList(); html += `<blockquote>${inlineMd(trimmed.replace(/^>\s?/, ''))}</blockquote>`; continue; }
    const liMatch = trimmed.match(/^[-*•]\s+(.+)$/);
    if (liMatch) { flushPara(); if (!inList) { html += '<ul>'; inList = true; } html += `<li>${inlineMd(liMatch[1])}</li>`; continue; }
    flushList();
    paraBuf.push(line);
  }
  flushPara(); flushList();
  if (inCode) html += `<pre><code>${escapeHtml(codeBuf.join('\n'))}</code></pre>`;
  return html;
}

function updateBadges() {
  if (!overview) return;
  el.badgeMemory.textContent = String(overview.memory?.total ?? 0);
  el.badgeAssets.textContent = String(overview.assets?.total ?? 0);
}

function renderMatchBadge(item, hasQuery) {
  if (!hasQuery) return '';
  const matched = Array.isArray(item.matched_by) ? item.matched_by : [];
  const hasVec = matched.includes('vector');
  const hasLex = matched.includes('lexical');
  const pct = typeof item.vector_similarity === 'number' && item.vector_similarity > 0
    ? ` · ${Math.round(item.vector_similarity * 100)}%`
    : '';
  if (hasVec && hasLex) return `<span class="match-badge match-hybrid">⚡ Hybrid${pct}</span>`;
  if (hasVec) return `<span class="match-badge match-semantic">✨ Semantic${pct}</span>`;
  if (hasLex) return '<span class="match-badge match-lexical">🔎 Exact</span>';
  return '';
}

function renderUnconfiguredNotice(msg) {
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

function syncFilterVisibility() {
  el.tabs.forEach((b) => b.classList.toggle('active', b.dataset.tab === activeTab));
  el.filtersMemory.classList.toggle('hidden', activeTab !== 'memory');
  el.filtersAssets.classList.toggle('hidden', activeTab !== 'assets');
  const isConst = activeTab === 'memory' && state.memory.viewMode === 'constellation';
  el.btnMemHidePrivate?.classList.toggle('active', state.memory.hidePrivate);
  el.btnMemConstellation?.classList.toggle('active', isConst);

  const isAssets = activeTab === 'assets';
  el.splitView.classList.toggle('hidden', isAssets || isConst);
  el.galleryView.classList.toggle('hidden', !isAssets);
  el.constellationView?.classList.toggle('hidden', !isConst);

  if (activeTab === 'memory') {
    el.searchInput.placeholder = 'Search memories (hybrid vector + FTS)…';
    el.searchInput.value = state.memory.query;
  } else {
    el.searchInput.placeholder = 'Search assets (images, video, audio)…';
    el.searchInput.value = state.assets.query;
  }
}

// ============================================================================
// MEMORY TAB
// ============================================================================

function renderMemoryFilters() {
  const { scopes, scope } = state.memory;
  el.memScope.innerHTML = '<option value="all">All scopes</option>';
  for (const s of scopes) {
    const opt = document.createElement('option');
    opt.value = s.scope;
    opt.textContent = `${s.scope} (${s.count})`;
    if (s.scope === scope) opt.selected = true;
    el.memScope.appendChild(opt);
  }
}

function renderMemoryList() {
  const { items, selectedUid, hidePrivate, query, degraded } = state.memory;
  const visible = hidePrivate ? items.filter((m) => !m.is_private) : items;
  const hasQuery = Boolean(query && query.trim());
  el.listMeta.textContent = `${visible.length} memories`
    + (hidePrivate && visible.length < items.length ? ` (${items.length - visible.length} private hidden)` : '')
    + (degraded ? ' · lexical fallback' : '');
  el.itemsList.innerHTML = '';
  if (!visible.length) {
    el.itemsList.innerHTML = '<div class="reader-empty"><p>No matching memories found.</p></div>';
    return;
  }

  for (const mem of visible) {
    const card = document.createElement('div');
    card.className = `item-card scope-accent${mem.is_private ? ' scope-private' : ''}${mem.uid === selectedUid ? ' active' : ''}`;
    const privBadge = mem.is_private ? '<span class="priv-badge">🔒 Private</span>' : '';
    const matchBadge = renderMatchBadge(mem, hasQuery);
    card.innerHTML = `
      <div class="card-top"><span class="card-badges-inline"><span class="card-scope ${mem.is_private ? 'private' : 'accent'}">${escapeHtml(mem.scope)}</span>${privBadge}${matchBadge}</span><span>${formatDate(mem.ts)}</span></div>
      <div class="card-title">${escapeHtml(mem.title)}</div>
      ${mem.excerpt ? `<div class="card-excerpt">${escapeHtml(mem.excerpt)}</div>` : ''}
    `;
    card.addEventListener('click', () => openMemory(mem.uid));
    el.itemsList.appendChild(card);
  }
}

async function openMemory(uid) {
  if (state.memory.viewMode === 'constellation') {
    state.memory.viewMode = 'list';
    stopConstellationOrbit();
    syncFilterVisibility();
  }
  state.memory.selectedUid = uid;
  renderMemoryList();
  el.splitView.classList.add('showing-detail');
  el.readerContent.innerHTML = '<div class="reader-empty"><p>Loading memory…</p></div>';
  try {
    const res = await app.callServerTool({ name: 'agent_vault_memory_get', arguments: { uid } });
    const mem = res?.structuredContent?.memory;
    if (!mem) return;
    state.memory.detail = mem;
    const canCtx = Boolean(hostCaps.updateModelContext);
    const canMsg = Boolean(hostCaps.message);
    const relatedList = Array.isArray(mem.related) ? mem.related : [];
    const relatedHtml = relatedList.length ? `
      <section class="related-section">
        <div class="related-header">
          <span>🌌 Semantically connected</span>
          <span class="related-sub">${mem.related_source === 'graph' ? 'kNN graph' : 'Live similarity'} · ${relatedList.length} links</span>
        </div>
        <div class="related-grid">
          ${relatedList.map((r) => `
            <button class="related-card" data-rel-uid="${escapeHtml(r.uid)}" type="button">
              <div class="related-top">
                <span>${escapeHtml(r.scope)} · ${formatDate(r.ts)}</span>
                <span class="related-sim">${Math.round((r.similarity || 0) * 100)}%</span>
              </div>
              <div class="related-title">${escapeHtml(r.title)}</div>
            </button>
          `).join('')}
        </div>
      </section>
    ` : '';

    el.readerContent.innerHTML = `
      <div class="doc-hero ${mem.is_private ? 'theme-private' : 'theme-accent'}">
        <div class="hero-eyebrow">
          <span class="card-badges-inline">
            <span class="pill ${mem.is_private ? 'pill-private' : 'pill-accent'}">${escapeHtml(mem.scope)}</span>
            ${mem.is_private ? '<span class="priv-badge">🔒 Private</span>' : ''}
          </span>
          <span>${formatDate(mem.ts)}</span>
        </div>
        <h1 class="hero-title">${escapeHtml(mem.title)}</h1>
      </div>
      ${(canCtx || canMsg) ? `<div class="action-bar">${canCtx ? '<button class="action-btn" id="btn-cite-mem">📎 Cite in next message</button>' : ''}${canMsg ? '<button class="action-btn primary" id="btn-ask-mem">💬 Discuss in chat</button>' : ''}</div>` : ''}
      <article class="prose">${renderMarkdown(mem.body)}</article>
      ${relatedHtml}
      <div class="doc-footer">uid: ${escapeHtml(mem.uid)} · src: ${escapeHtml(mem.src || 'mcp')} · sha256: ${escapeHtml(mem.sha256)}</div>
      <div class="nav-row">
        ${mem.prev ? `<button class="nav-btn" id="btn-prev-mem">← ${escapeHtml(mem.prev.title)}</button>` : '<span></span>'}
        ${mem.next ? `<button class="nav-btn" id="btn-next-mem">${escapeHtml(mem.next.title)} →</button>` : '<span></span>'}
      </div>
    `;

    el.readerContent.querySelectorAll('.related-card').forEach((btn) => {
      btn.addEventListener('click', () => openMemory(btn.dataset.relUid));
    });
    document.getElementById('btn-prev-mem')?.addEventListener('click', () => openMemory(mem.prev.uid));
    document.getElementById('btn-next-mem')?.addEventListener('click', () => openMemory(mem.next.uid));
    document.getElementById('btn-cite-mem')?.addEventListener('click', async () => {
      const text = `[Agent Vault Memory · ${mem.uid} · ${mem.ts}]\nScope: ${mem.scope}\nTitle: ${mem.title}\n\n${mem.body}`;
      await app.updateModelContext({ content: [{ type: 'text', text }] });
      showToast('Memory attached to your next message');
    });
    document.getElementById('btn-ask-mem')?.addEventListener('click', async () => {
      const msg = `Let's review this Agent Vault memory: "${mem.title}" (uid ${mem.uid}, scope ${mem.scope}).`;
      await app.sendMessage({ role: 'user', content: [{ type: 'text', text: msg }] });
      showToast('Sent to chat');
    });
  } catch (err) {
    el.readerContent.innerHTML = `<div class="reader-empty"><p>Error: ${escapeHtml(err.message || err)}</p></div>`;
  }
}

async function fetchMemoryList(autoSelect = false) {
  if (!configured) { renderUnconfiguredNotice(configError); return; }
  const res = await app.callServerTool({
    name: 'agent_vault_memory_list',
    arguments: {
      scope: state.memory.scope,
      query: state.memory.query,
      limit: 250,
      exclude_private: state.memory.hidePrivate,
    },
  });
  const data = res?.structuredContent;
  if (!data) return;
  state.memory.items = data.memories || [];
  state.memory.scopes = data.scopes || [];
  state.memory.degraded = data.degraded || null;
  renderMemoryFilters();
  renderMemoryList();
  if (state.memory.viewMode === 'constellation') {
    await openConstellation();
    return;
  }
  if (autoSelect && state.memory.items.length) {
    const visible = state.memory.hidePrivate ? state.memory.items.filter((x) => !x.is_private) : state.memory.items;
    if (visible.length) {
      const target = state.memory.selectedUid && visible.some((x) => x.uid === state.memory.selectedUid)
        ? state.memory.selectedUid
        : visible[0].uid;
      await openMemory(target);
    }
  }
}

// ============================================================================
// ASSETS TAB (Dynamic Collections)
// ============================================================================

function renderAssetFilters() {
  const ovCols = overview?.assets?.collections || {};
  const colNames = Object.keys(ovCols).sort();
  if (state.assets.collection !== 'all' && !colNames.includes(state.assets.collection)) {
    colNames.push(state.assets.collection);
  }
  el.assetColSeg.innerHTML = '';
  const allBtn = document.createElement('button');
  allBtn.className = `seg-btn${state.assets.collection === 'all' ? ' active' : ''}`;
  allBtn.dataset.col = 'all';
  allBtn.textContent = 'All';
  allBtn.addEventListener('click', () => {
    state.assets.collection = 'all';
    closeAssetDetail();
    fetchAssetList();
  });
  el.assetColSeg.appendChild(allBtn);

  for (const col of colNames) {
    const btn = document.createElement('button');
    const isPriv = col.toLowerCase() === 'private';
    btn.className = `seg-btn${isPriv ? ' seg-private' : ' seg-accent'}${state.assets.collection === col ? ' active' : ''}`;
    btn.dataset.col = col;
    btn.textContent = isPriv ? `🔒 ${col}` : col;
    btn.addEventListener('click', () => {
      state.assets.collection = col;
      closeAssetDetail();
      fetchAssetList();
    });
    el.assetColSeg.appendChild(btn);
  }

  el.btnBlurPrivate.classList.toggle('active', blurPrivate);
  el.galleryView.classList.toggle('blur-private', blurPrivate);
}

function renderAssetGrid() {
  const { items, query, degraded } = state.assets;
  const ov = overview?.assets;
  const hasQuery = Boolean(query && query.trim());
  const colBreakdown = ov?.collections
    ? Object.entries(ov.collections).map(([k, v]) => `${v} ${k}`).join(' · ')
    : '';
  el.galleryMeta.textContent = `${items.length} assets`
    + (colBreakdown ? ` · ${colBreakdown}` : '')
    + (degraded ? ' · lexical fallback' : '');
  el.galleryGrid.innerHTML = '';

  if (!items.length) {
    el.galleryGrid.innerHTML = '<div class="reader-empty"><p>No assets found for this filter.</p></div>';
    return;
  }

  const missingUids = [];

  for (const entry of items) {
    const card = document.createElement('div');
    const isPriv = Boolean(entry.is_private || String(entry.collection).toLowerCase() === 'private');
    card.className = `gal-card col-${isPriv ? 'private' : escapeHtml(entry.collection)}`;
    card.dataset.uid = entry.uid;

    const colBadge = isPriv
      ? `<span class="gal-badge gal-badge-private">🔒 ${escapeHtml(entry.collection)}</span>`
      : `<span class="gal-badge gal-badge-public">${escapeHtml(entry.collection)}</span>`;

    const extraBadge = entry.media_count > 1 ? `<span class="gal-badge">+${entry.media_count - 1}</span>` : '';
    const matchBadge = renderMatchBadge(entry, hasQuery);

    const cachedThumb = thumbCache.get(entry.uid);
    if (!cachedThumb) missingUids.push(entry.uid);

    const thumbHtml = cachedThumb
      ? `<img src="${cachedThumb}" alt="${escapeHtml(entry.title)}" />`
      : `<div class="gal-thumb-placeholder" data-thumb-slot="${escapeHtml(entry.uid)}">🖼️</div>`;

    card.innerHTML = `
      <div class="gal-thumb-wrap">
        ${thumbHtml}
        <div class="gal-badges">
          ${colBadge}
          ${extraBadge}
        </div>
      </div>
      <div class="gal-card-body">
        <div class="gal-card-date">${formatDate(entry.ts)} ${matchBadge}</div>
        <div class="gal-card-title">${escapeHtml(entry.title)}</div>
      </div>
    `;
    card.addEventListener('click', () => openAssetEntry(entry.uid));
    el.galleryGrid.appendChild(card);
  }

  if (missingUids.length) {
    loadThumbsInBatches(missingUids);
  }
}

async function loadThumbsInBatches(uids) {
  const gen = ++thumbLoadGen;
  const BATCH = 12;
  for (let i = 0; i < uids.length; i += BATCH) {
    if (gen !== thumbLoadGen) return;
    const chunk = uids.slice(i, i + BATCH);
    try {
      const res = await app.callServerTool({
        name: 'agent_vault_asset_thumbs',
        arguments: { uids: chunk },
      });
      if (gen !== thumbLoadGen) return;
      const map = res?.structuredContent?.thumbs || {};
      for (const [uid, dataUri] of Object.entries(map)) {
        thumbCache.set(uid, dataUri);
        const slot = el.galleryGrid.querySelector(`[data-thumb-slot="${CSS.escape(uid)}"]`);
        if (slot) {
          const img = document.createElement('img');
          img.src = dataUri;
          img.alt = '';
          slot.replaceWith(img);
        }
      }
    } catch {
      // keep placeholder
    }
  }
}

async function fetchFullMedia(descriptor, role = 'image') {
  const key = `${role}|${descriptor}`;
  if (fullMediaCache.has(key)) return fullMediaCache.get(key);
  const res = await app.callServerTool({
    name: 'agent_vault_asset_media',
    arguments: { descriptor, role },
  });
  const data = res?.structuredContent || null;
  if (data) fullMediaCache.set(key, data);
  return data;
}

async function openAssetEntry(uid) {
  state.assets.selectedUid = uid;
  state.assets.activeMediaIdx = 0;
  el.galleryGridPanel.classList.add('hidden');
  el.galleryDetailPanel.classList.remove('hidden');
  el.galleryDetailBody.innerHTML = '<div class="reader-empty"><p>Loading asset…</p></div>';

  try {
    const res = await app.callServerTool({ name: 'agent_vault_asset_get', arguments: { uid } });
    const entry = res?.structuredContent?.entry;
    if (!entry) return;
    state.assets.detail = entry;
    await renderAssetDetail(entry);
  } catch (err) {
    el.galleryDetailBody.innerHTML = `<div class="reader-empty"><p>Error: ${escapeHtml(err.message || err)}</p></div>`;
  }
}

async function renderAssetDetail(entry) {
  el.galleryDetailNav.innerHTML = '';
  const visualMedia = (entry.media || []).filter((m) => m.role !== 'audio');
  const audioMedia = (entry.media || []).filter((m) => m.role === 'audio');
  const activeItem = visualMedia[state.assets.activeMediaIdx] || visualMedia[0];
  const isPriv = Boolean(entry.is_private || String(entry.collection).toLowerCase() === 'private');

  const canCtx = Boolean(hostCaps.updateModelContext);
  const canMsg = Boolean(hostCaps.message);

  const initialThumb = thumbCache.get(entry.uid);
  const initialStageHtml = initialThumb
    ? `<img id="stage-active-img" src="${initialThumb}" alt="${escapeHtml(entry.title)}" />`
    : '<div class="reader-empty"><p>Loading full media…</p></div>';

  el.galleryDetailBody.innerHTML = `
    <div class="stage-media-box" id="stage-media-box">${initialStageHtml}</div>

    ${visualMedia.length > 1 ? `
      <div class="media-strip">
        ${visualMedia.map((m, idx) => `
          <button class="media-strip-item${idx === state.assets.activeMediaIdx ? ' active' : ''}" data-midx="${idx}" type="button">
            <span>${m.role === 'video' ? '🎬' : '🖼️'}</span>
            <span>${escapeHtml(m.label || (m.role === 'video' ? 'Video' : `Media ${idx + 1}`))}</span>
          </button>
        `).join('')}
      </div>
    ` : ''}

    <div id="audio-cards-wrap">
      ${audioMedia.map((a, idx) => `
        <div class="audio-card" data-audio-idx="${idx}">
          <span>🎵 <strong>${escapeHtml(a.label || 'Audio')}</strong></span>
          <span class="meta-loading">Loading audio…</span>
        </div>
      `).join('')}
    </div>

    <div class="doc-hero ${isPriv ? 'theme-private' : 'theme-accent'}">
      <div class="hero-eyebrow">
        <span class="pill ${isPriv ? 'pill-private' : 'pill-accent'}">${isPriv ? '🔒 ' : ''}${escapeHtml(entry.collection)}</span>
        <span>${formatDate(entry.ts)}</span>
      </div>
      <h1 class="hero-title">${escapeHtml(entry.title)}</h1>
      <div class="hero-meta-row">
        ${(entry.tags || []).map((t) => `<span class="facet-chip">#${escapeHtml(t)}</span>`).join('')}
      </div>
    </div>

    ${(canCtx || canMsg) ? `
      <div class="action-bar">
        ${canCtx ? '<button class="action-btn" id="btn-cite-asset">📎 Cite in next message</button>' : ''}
        ${canMsg ? '<button class="action-btn primary" id="btn-ask-asset">💬 Discuss in chat</button>' : ''}
      </div>
    ` : ''}

    ${entry.description ? `<div class="meta-box"><div class="meta-box-label">Description</div><div class="prose">${renderMarkdown(entry.description)}</div></div>` : ''}

    <div class="doc-footer">uid: ${escapeHtml(entry.uid)} · file: ${escapeHtml(activeItem?.rel_path || '')}</div>
  `;

  el.galleryDetailBody.querySelectorAll('.media-strip-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.assets.activeMediaIdx = Number(btn.dataset.midx);
      renderAssetDetail(entry);
    });
  });

  document.getElementById('btn-cite-asset')?.addEventListener('click', async () => {
    const text = `[Agent Vault Asset · ${entry.collection} · ${entry.uid} · ${entry.ts}]\nTitle: ${entry.title}\n${entry.description || ''}`;
    await app.updateModelContext({ content: [{ type: 'text', text }] });
    showToast('Asset attached to your next message');
  });

  document.getElementById('btn-ask-asset')?.addEventListener('click', async () => {
    const msg = `Let's look at Agent Vault asset "${entry.title}" (collection ${entry.collection}, uid ${entry.uid}).`;
    await app.sendMessage({ role: 'user', content: [{ type: 'text', text: msg }] });
    showToast('Sent to chat');
  });

  if (activeItem) {
    try {
      const mData = await fetchFullMedia(activeItem.descriptor, activeItem.role);
      const box = document.getElementById('stage-media-box');
      if (box && mData && state.assets.selectedUid === entry.uid) {
        if (mData.kind === 'video') {
          box.innerHTML = `<video src="${escapeHtml(mData.url)}" ${mData.poster ? `poster="${mData.poster}"` : ''} controls playsinline preload="metadata"></video>`;
        } else if (mData.data_uri) {
          box.innerHTML = `<img src="${mData.data_uri}" alt="${escapeHtml(activeItem.label || entry.title)}" />`;
        }
      }
    } catch {
      // keep preview thumb
    }
  }

  for (let idx = 0; idx < audioMedia.length; idx++) {
    const a = audioMedia[idx];
    try {
      const aData = await fetchFullMedia(a.descriptor, 'audio');
      const card = el.galleryDetailBody.querySelector(`[data-audio-idx="${idx}"]`);
      if (card && aData && state.assets.selectedUid === entry.uid) {
        const src = aData.data_uri || aData.url;
        card.innerHTML = `<span>🎵 <strong>${escapeHtml(a.label || 'Audio')}</strong></span><audio src="${escapeHtml(src)}" controls preload="metadata"></audio>`;
      }
    } catch {
      // ignore
    }
  }
}

function closeAssetDetail() {
  state.assets.selectedUid = null;
  el.galleryDetailPanel.classList.add('hidden');
  el.galleryGridPanel.classList.remove('hidden');
}

async function fetchAssetList() {
  if (!configured) { renderUnconfiguredNotice(configError); return; }
  const res = await app.callServerTool({
    name: 'agent_vault_asset_list',
    arguments: { collection: state.assets.collection, query: state.assets.query },
  });
  const data = res?.structuredContent;
  if (!data) return;
  state.assets.items = data.entries || [];
  state.assets.collections = data.collections || [];
  state.assets.degraded = data.degraded || null;
  renderAssetFilters();
  renderAssetGrid();
}

// ============================================================================
// 3D SEMANTIC CONSTELLATION GRAPH (Pure Canvas 2D)
// ============================================================================

const SCOPE_PALETTE = [
  '#00e5ff', '#3ddc84', '#f5c451', '#a78bfa',
  '#f472b6', '#38bdf8', '#fb923c', '#c084fc',
];

function makeBgStars(count = 130) {
  const out = [];
  const goldenAngle = Math.PI * (3 - Math.sqrt(5));
  for (let i = 0; i < count; i++) {
    const y = 1 - (i / (count - 1)) * 2;
    const r = Math.sqrt(Math.max(0, 1 - y * y));
    const theta = goldenAngle * i;
    const rad = 680 + ((i * 73) % 160);
    out.push({
      x: Math.cos(theta) * r * rad,
      y: y * rad,
      z: Math.sin(theta) * r * rad,
      size: 0.7 + ((i * 19) % 10) / 10,
      alpha: 0.16 + ((i * 37) % 30) / 100,
    });
  }
  return out;
}

const constState = {
  nodes: [],
  edges: [],
  adj: new Map(),
  nodeMap: new Map(),
  projected: [],
  bgStars: makeBgStars(130),
  yaw: 0.45,
  pitch: 0.25,
  fov: 520,
  camDist: 560,
  panX: 0,
  panY: 0,
  autoRotate: true,
  rafId: null,
  dragging: false,
  dragMode: 'rotate',
  moved: false,
  lastX: 0,
  lastY: 0,
  hoverUid: null,
  selectedUid: null,
  highlightScope: null,
  bound: false,
};

const scopeColorMap = new Map();
function scopeColor(scope) {
  const key = scope || 'note';
  if (scopeColorMap.has(key)) return scopeColorMap.get(key);
  let h = 0;
  for (let i = 0; i < key.length; i++) h = (h * 31 + key.charCodeAt(i)) >>> 0;
  const col = scopeColorMap.size < SCOPE_PALETTE.length
    ? SCOPE_PALETTE[scopeColorMap.size]
    : `hsl(${h % 360}, 78%, 66%)`;
  scopeColorMap.set(key, col);
  return col;
}

function project3D(x, y, z, cx, cy, cosY, sinY, cosP, sinP) {
  const rx = x * cosY - z * sinY;
  const rz1 = x * sinY + z * cosY;
  const ry = y * cosP - rz1 * sinP;
  const rz = y * sinP + rz1 * cosP;
  const scale = constState.fov / Math.max(90, constState.camDist - rz);
  return { sx: cx + rx * scale, sy: cy + ry * scale, rz, scale };
}

function stopConstellationOrbit() {
  if (constState.rafId !== null) {
    cancelAnimationFrame(constState.rafId);
    constState.rafId = null;
  }
}

function startConstellationOrbit() {
  if (constState.rafId !== null || !constState.autoRotate) return;
  const tick = () => {
    if (activeTab !== 'memory' || state.memory.viewMode !== 'constellation' || !constState.autoRotate) {
      constState.rafId = null;
      return;
    }
    if (!constState.dragging && !constState.hoverUid && !constState.selectedUid) {
      constState.yaw += 0.0028;
      drawConstellation();
    }
    constState.rafId = requestAnimationFrame(tick);
  };
  constState.rafId = requestAnimationFrame(tick);
}

function buildConstellationLayout(rawNodes, rawEdges) {
  const scopes = [...new Set(rawNodes.map((n) => n.scope || 'note'))];
  const anchorMap = new Map();
  const goldenAngle = Math.PI * (3 - Math.sqrt(5));
  scopes.forEach((sc, idx) => {
    if (scopes.length === 1) {
      anchorMap.set(sc, { x: 0, y: 0, z: 0 });
      return;
    }
    const y = 1 - (idx / (scopes.length - 1)) * 2;
    const r = Math.sqrt(Math.max(0, 1 - y * y));
    const theta = goldenAngle * idx;
    const rad = 155;
    anchorMap.set(sc, {
      x: Math.cos(theta) * r * rad,
      y: y * rad * 0.85,
      z: Math.sin(theta) * r * rad,
    });
  });

  const nodes = rawNodes.map((n, idx) => {
    const anchor = anchorMap.get(n.scope || 'note') || { x: 0, y: 0, z: 0 };
    const phi = Math.acos(1 - 2 * (((idx * 37) % Math.max(1, rawNodes.length)) + 0.5) / Math.max(1, rawNodes.length));
    const theta = idx * 2.39996;
    const jitterR = 26 + ((idx * 19) % 58);
    return {
      ...n,
      x: anchor.x + Math.sin(phi) * Math.cos(theta) * jitterR,
      y: anchor.y + Math.cos(phi) * jitterR,
      z: anchor.z + Math.sin(phi) * Math.sin(theta) * jitterR,
      vx: 0, vy: 0, vz: 0, deg: 0,
    };
  });

  const nodeMap = new Map(nodes.map((n) => [n.uid, n]));
  const adj = new Map(nodes.map((n) => [n.uid, []]));
  const edges = [];
  for (const e of rawEdges) {
    const a = nodeMap.get(e.source);
    const b = nodeMap.get(e.target);
    if (!a || !b || a === b) continue;
    a.deg += 1;
    b.deg += 1;
    edges.push(e);
    adj.get(a.uid).push({ uid: b.uid, similarity: e.similarity });
    adj.get(b.uid).push({ uid: a.uid, similarity: e.similarity });
  }
  for (const list of adj.values()) list.sort((p, q) => q.similarity - p.similarity);

  const N = nodes.length;
  for (let iter = 0; iter < 95; iter++) {
    const cool = 1 - iter / 100;
    for (let i = 0; i < N; i++) {
      const u = nodes[i];
      const anchor = anchorMap.get(u.scope || 'note') || { x: 0, y: 0, z: 0 };
      u.vx += (anchor.x - u.x) * 0.015;
      u.vy += (anchor.y - u.y) * 0.015;
      u.vz += (anchor.z - u.z) * 0.015;
      u.vx += -u.x * 0.0028;
      u.vy += -u.y * 0.0028;
      u.vz += -u.z * 0.0028;
      for (let j = i + 1; j < N; j++) {
        const v = nodes[j];
        const dx = u.x - v.x;
        const dy = u.y - v.y;
        const dz = u.z - v.z;
        const d2 = dx * dx + dy * dy + dz * dz + 36;
        if (d2 > 45000) continue;
        const f = 760 / d2;
        const dist = Math.sqrt(d2);
        const fx = (dx / dist) * f;
        const fy = (dy / dist) * f;
        const fz = (dz / dist) * f;
        u.vx += fx; u.vy += fy; u.vz += fz;
        v.vx -= fx; v.vy -= fy; v.vz -= fz;
      }
    }
    for (const e of edges) {
      const a = nodeMap.get(e.source);
      const b = nodeMap.get(e.target);
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dz = b.z - a.z;
      const dist = Math.sqrt(dx * dx + dy * dy + dz * dz) || 1;
      const target = 68 - Math.min(30, (e.similarity || 0.45) * 38);
      const pull = (dist - target) * 0.032;
      const fx = (dx / dist) * pull;
      const fy = (dy / dist) * pull;
      const fz = (dz / dist) * pull;
      a.vx += fx; a.vy += fy; a.vz += fz;
      b.vx -= fx; b.vy -= fy; b.vz -= fz;
    }
    for (const u of nodes) {
      u.vx *= 0.82; u.vy *= 0.82; u.vz *= 0.82;
      u.x += u.vx * cool; u.y += u.vy * cool; u.z += u.vz * cool;
    }
  }

  if (N > 0) {
    let mx = 0; let my = 0; let mz = 0;
    for (const u of nodes) { mx += u.x; my += u.y; mz += u.z; }
    mx /= N; my /= N; mz /= N;
    for (const u of nodes) { u.x -= mx; u.y -= my; u.z -= mz; }
  }

  constState.nodes = nodes;
  constState.edges = edges;
  constState.nodeMap = nodeMap;
  constState.adj = adj;
}

function drawConstellation() {
  const canvas = el.constellationCanvas;
  const stage = el.constellationStage;
  if (!canvas || !stage) return;
  const rect = stage.getBoundingClientRect();
  if (!rect.width || !rect.height) return;

  const dpr = window.devicePixelRatio || 1;
  if (canvas.width !== Math.round(rect.width * dpr) || canvas.height !== Math.round(rect.height * dpr)) {
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
  }

  const ctx = canvas.getContext('2d');
  ctx.save();
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, rect.width, rect.height);

  const cx = rect.width / 2 + constState.panX;
  const cy = rect.height / 2 + constState.panY;
  const cosY = Math.cos(constState.yaw);
  const sinY = Math.sin(constState.yaw);
  const cosP = Math.cos(constState.pitch);
  const sinP = Math.sin(constState.pitch);
  const focusUid = constState.hoverUid || constState.selectedUid;
  const focusNeighbors = focusUid ? new Set((constState.adj.get(focusUid) || []).map((x) => x.uid)) : null;

  const bgCosY = Math.cos(constState.yaw * 0.45);
  const bgSinY = Math.sin(constState.yaw * 0.45);
  const bgCosP = Math.cos(constState.pitch * 0.45);
  const bgSinP = Math.sin(constState.pitch * 0.45);
  ctx.fillStyle = '#dbeafe';
  for (const s of constState.bgStars) {
    const p = project3D(s.x, s.y, s.z, rect.width / 2, rect.height / 2, bgCosY, bgSinY, bgCosP, bgSinP);
    if (p.rz < -450 || p.sx < -10 || p.sy < -10 || p.sx > rect.width + 10 || p.sy > rect.height + 10) continue;
    ctx.globalAlpha = s.alpha;
    ctx.beginPath();
    ctx.arc(p.sx, p.sy, s.size, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.globalAlpha = 1;

  const projMap = new Map();
  const projected = [];
  for (const n of constState.nodes) {
    const p = project3D(n.x, n.y, n.z, cx, cy, cosY, sinY, cosP, sinP);
    const depthFade = Math.max(0.32, Math.min(1.0, (p.rz + 260) / 480));
    const entry = { node: n, ...p, depthFade };
    projMap.set(n.uid, entry);
    projected.push(entry);
  }
  projected.sort((a, b) => a.rz - b.rz);

  for (const e of constState.edges) {
    const pa = projMap.get(e.source);
    const pb = projMap.get(e.target);
    if (!pa || !pb) continue;
    const isHit = focusUid && (e.source === focusUid || e.target === focusUid);
    const scopeMatch = !constState.highlightScope || pa.node.scope === constState.highlightScope || pb.node.scope === constState.highlightScope;
    const avgDepth = (pa.depthFade + pb.depthFade) * 0.5;
    let alpha = (0.06 + Math.max(0, (e.similarity || 0.45) - 0.4) * 0.28) * avgDepth;
    if (focusUid) alpha = isHit ? 0.88 : 0.025;
    else if (!scopeMatch) alpha = 0.025;

    ctx.strokeStyle = isHit ? 'rgba(0, 229, 255, 0.9)' : `rgba(148, 178, 225, ${alpha.toFixed(3)})`;
    ctx.lineWidth = isHit ? 1.85 : Math.max(0.55, 0.85 * avgDepth);
    ctx.beginPath();
    ctx.moveTo(pa.sx, pa.sy);
    ctx.lineTo(pb.sx, pb.sy);
    ctx.stroke();
  }

  const hitList = [];
  for (const p of projected) {
    const n = p.node;
    if (p.sx < -40 || p.sy < -40 || p.sx > rect.width + 40 || p.sy > rect.height + 40) continue;

    const isSelected = n.uid === constState.selectedUid;
    const isHovered = n.uid === constState.hoverUid;
    const isNeighbor = focusNeighbors && focusNeighbors.has(n.uid);
    const dimOut = (focusUid && !isSelected && !isHovered && !isNeighbor)
      || (constState.highlightScope && n.scope !== constState.highlightScope);

    const baseR = Math.max(3.0, Math.min(8.8, 3.0 + Math.sqrt(n.deg) * 1.25));
    const sr = Math.max(2.2, baseR * p.scale * (isSelected || isHovered ? 1.38 : 1));
    const col = scopeColor(n.scope);
    const alpha = dimOut ? 0.14 * p.depthFade : Math.min(1, 0.42 + 0.58 * p.depthFade);

    if (!dimOut && (n.deg >= 4 || isSelected || isHovered || p.depthFade > 0.72)) {
      ctx.beginPath();
      ctx.arc(p.sx, p.sy, sr * 2.25, 0, Math.PI * 2);
      ctx.fillStyle = col;
      ctx.globalAlpha = (isSelected || isHovered ? 0.34 : 0.13) * p.depthFade;
      ctx.fill();
    }

    ctx.globalAlpha = alpha;
    ctx.beginPath();
    ctx.arc(p.sx, p.sy, sr, 0, Math.PI * 2);
    ctx.fillStyle = col;
    ctx.fill();

    if (isSelected || isHovered) {
      ctx.globalAlpha = 1;
      ctx.lineWidth = 2;
      ctx.strokeStyle = '#ffffff';
      ctx.stroke();
    }

    const showLabel = isSelected || isHovered || (isNeighbor && focusNeighbors.size <= 6)
      || (constState.camDist < 380 && p.depthFade > 0.62 && !dimOut);
    if (showLabel) {
      ctx.globalAlpha = dimOut ? 0.2 : Math.min(0.96, 0.5 + 0.5 * p.depthFade);
      ctx.font = '600 10.5px Inter, system-ui, sans-serif';
      ctx.fillStyle = '#edf2fa';
      const label = n.title.length > 34 ? n.title.slice(0, 33) + '…' : n.title;
      ctx.fillText(label, p.sx + sr + 5, p.sy + 3);
    }
    hitList.push({ node: n, sx: p.sx, sy: p.sy, sr });
  }
  constState.projected = hitList;
  ctx.restore();
}

function findConstellationNodeAt(clientX, clientY) {
  const rect = el.constellationCanvas.getBoundingClientRect();
  const px = clientX - rect.left;
  const py = clientY - rect.top;
  for (let i = constState.projected.length - 1; i >= 0; i--) {
    const p = constState.projected[i];
    const hitR = Math.max(10, p.sr + 5);
    const d2 = (px - p.sx) ** 2 + (py - p.sy) ** 2;
    if (d2 <= hitR * hitR) return p.node;
  }
  return null;
}

function renderConstellationCard(node) {
  if (!node) {
    el.constellationCard.classList.add('hidden');
    return;
  }
  const neighbors = (constState.adj.get(node.uid) || []).slice(0, 5);
  el.constellationCard.classList.remove('hidden');
  el.constellationCard.innerHTML = `
    <div class="hero-eyebrow">
      <span class="pill" style="border-color:${scopeColor(node.scope)};color:${scopeColor(node.scope)}">${escapeHtml(node.scope)} · ${formatDate(node.ts)}</span>
      <button class="const-card-close" id="btn-const-card-close" type="button" title="Close">✕</button>
    </div>
    <div style="font-size:13.5px;font-weight:700;line-height:1.35">${escapeHtml(node.title)}</div>
    ${node.is_private ? '<span class="priv-badge" style="align-self:flex-start">🔒 Private</span>' : ''}
    ${neighbors.length ? `
      <div class="related-sub" style="margin-top:4px">Connections (${neighbors.length}):</div>
      <div class="const-card-neighbors">
        ${neighbors.map((nb) => {
          const target = constState.nodeMap.get(nb.uid);
          if (!target) return '';
          return `<button class="const-neighbor-btn" data-jump-uid="${escapeHtml(target.uid)}" type="button"><span>${escapeHtml(target.title)}</span><span class="related-sim">${Math.round(nb.similarity * 100)}%</span></button>`;
        }).join('')}
      </div>
    ` : '<div class="related-sub">No links above similarity threshold.</div>'}
    <button class="action-btn primary" id="btn-const-open-mem" type="button" style="justify-content:center;margin-top:4px">Read full memory →</button>
  `;
  document.getElementById('btn-const-card-close')?.addEventListener('click', () => {
    constState.selectedUid = null;
    renderConstellationCard(null);
    drawConstellation();
  });
  document.getElementById('btn-const-open-mem')?.addEventListener('click', () => openMemory(node.uid));
  el.constellationCard.querySelectorAll('[data-jump-uid]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = constState.nodeMap.get(btn.dataset.jumpUid);
      if (target) {
        constState.selectedUid = target.uid;
        renderConstellationCard(target);
        drawConstellation();
      }
    });
  });
}

function bindConstellationEvents() {
  if (constState.bound || !el.constellationCanvas) return;
  constState.bound = true;
  const canvas = el.constellationCanvas;

  canvas.addEventListener('contextmenu', (e) => e.preventDefault());
  canvas.addEventListener('mousedown', (e) => {
    constState.dragging = true;
    constState.dragMode = (e.shiftKey || e.button === 2) ? 'pan' : 'rotate';
    constState.moved = false;
    constState.lastX = e.clientX;
    constState.lastY = e.clientY;
  });
  window.addEventListener('mousemove', (e) => {
    if (activeTab !== 'memory' || state.memory.viewMode !== 'constellation') return;
    if (constState.dragging) {
      const dx = e.clientX - constState.lastX;
      const dy = e.clientY - constState.lastY;
      if (Math.abs(dx) > 2 || Math.abs(dy) > 2) constState.moved = true;
      if (constState.dragMode === 'pan') {
        constState.panX += dx;
        constState.panY += dy;
      } else {
        constState.yaw += dx * 0.0075;
        constState.pitch = Math.max(-1.45, Math.min(1.45, constState.pitch + dy * 0.0075));
      }
      constState.lastX = e.clientX;
      constState.lastY = e.clientY;
      drawConstellation();
      return;
    }
    if (e.target !== canvas) return;
    const hit = findConstellationNodeAt(e.clientX, e.clientY);
    const nextHover = hit ? hit.uid : null;
    if (nextHover !== constState.hoverUid) {
      constState.hoverUid = nextHover;
      drawConstellation();
    }
    if (hit) {
      const rect = el.constellationStage.getBoundingClientRect();
      el.constellationTooltip.classList.remove('hidden');
      el.constellationTooltip.style.left = `${Math.min(rect.width - 270, Math.max(8, e.clientX - rect.left + 12))}px`;
      el.constellationTooltip.style.top = `${Math.max(8, e.clientY - rect.top - 10)}px`;
      el.constellationTooltip.innerHTML = `<strong>${escapeHtml(hit.title)}</strong><br><span style="color:#a2aec4">${escapeHtml(hit.scope)} · ${formatDate(hit.ts)} · ${hit.deg} links</span>`;
      canvas.style.cursor = 'pointer';
    } else {
      el.constellationTooltip.classList.add('hidden');
      canvas.style.cursor = 'grab';
    }
  });
  window.addEventListener('mouseup', (e) => {
    if (!constState.dragging) return;
    const wasMoved = constState.moved;
    const wasRotate = constState.dragMode === 'rotate';
    constState.dragging = false;
    if (!wasMoved && wasRotate && e.target === canvas) {
      const hit = findConstellationNodeAt(e.clientX, e.clientY);
      constState.selectedUid = hit ? hit.uid : null;
      renderConstellationCard(hit);
      drawConstellation();
    }
  });
  canvas.addEventListener('wheel', (e) => {
    e.preventDefault();
    const factor = e.deltaY > 0 ? 1.12 : 0.89;
    constState.camDist = Math.max(220, Math.min(1150, constState.camDist * factor));
    drawConstellation();
  }, { passive: false });
  window.addEventListener('resize', () => {
    if (activeTab === 'memory' && state.memory.viewMode === 'constellation') drawConstellation();
  });
}

async function openConstellation() {
  if (!configured) { renderUnconfiguredNotice(configError); return; }
  state.memory.viewMode = 'constellation';
  syncFilterVisibility();
  bindConstellationEvents();
  el.constellationMeta.textContent = 'Loading 3D constellation…';
  el.constellationCard.classList.add('hidden');

  try {
    const res = await app.callServerTool({
      name: 'agent_vault_memory_graph',
      arguments: { scope: state.memory.scope },
    });
    const data = res?.structuredContent;
    if (!data) return;
    state.memory.graph = data;
    const visibleNodes = state.memory.hidePrivate ? (data.nodes || []).filter((n) => !n.is_private) : (data.nodes || []);
    const visSet = new Set(visibleNodes.map((n) => n.uid));
    const visibleEdges = (data.edges || []).filter((e) => visSet.has(e.source) && visSet.has(e.target));

    constState.yaw = 0.45;
    constState.pitch = 0.25;
    constState.camDist = 560;
    constState.panX = 0;
    constState.panY = 0;
    constState.selectedUid = null;
    constState.hoverUid = null;
    constState.highlightScope = null;
    buildConstellationLayout(visibleNodes, visibleEdges);

    el.constellationMeta.textContent = `${visibleNodes.length} memories · ${visibleEdges.length} semantic links (3D)` + (data.note ? ` · ${data.note}` : '');
    el.constellationLegend.innerHTML = '';
    for (const sc of (data.scopes || []).slice(0, 8)) {
      const btn = document.createElement('button');
      btn.className = 'legend-pill';
      btn.innerHTML = `<span class="legend-dot" style="background:${scopeColor(sc.scope)}"></span><span>${escapeHtml(sc.scope)} (${sc.count})</span>`;
      btn.addEventListener('click', () => {
        constState.highlightScope = constState.highlightScope === sc.scope ? null : sc.scope;
        el.constellationLegend.querySelectorAll('.legend-pill').forEach((p) => p.classList.remove('active'));
        if (constState.highlightScope) btn.classList.add('active');
        drawConstellation();
      });
      el.constellationLegend.appendChild(btn);
    }
    el.btnConstAuto?.classList.toggle('active', constState.autoRotate);
    drawConstellation();
    startConstellationOrbit();
  } catch (err) {
    el.constellationMeta.textContent = `Error loading constellation: ${err?.message || err}`;
  }
}

// ============================================================================
// TAB SWITCHING & HYDRATION
// ============================================================================

async function switchTab(tab) {
  activeTab = tab;
  if (tab !== 'memory') {
    state.memory.viewMode = 'list';
    stopConstellationOrbit();
  }
  el.splitView.classList.remove('showing-detail');
  syncFilterVisibility();
  if (!configured) {
    renderUnconfiguredNotice(configError);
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
    else { closeAssetDetail(); renderAssetGrid(); }
  }
}

async function hydrateFromPayload(data) {
  if (!data) return;
  configured = data.configured !== false;
  configError = data.error || '';
  if (data.media_origin) mediaOrigin = data.media_origin;
  if (data.media_token) mediaToken = data.media_token;
  overview = data.overview || overview;
  updateBadges();

  if (data.memory) {
    state.memory.items = data.memory.memories || [];
    state.memory.scopes = data.memory.scopes || [];
  }
  if (data.assets) {
    state.assets.items = data.assets.entries || [];
    state.assets.collections = data.assets.collections || [];
  }
  if (data.collection) state.assets.collection = data.collection;

  const targetTab = ['memory', 'assets'].includes(data.tab) ? data.tab : activeTab;
  if (data.query) state[targetTab].query = data.query;
  if (data.uid) state[targetTab].selectedUid = data.uid;
  await switchTab(targetTab);
  if (configured && configError) showToast(configError);
}

async function bootstrap() {
  const res = await app.callServerTool({
    name: 'agent_vault_bootstrap',
    arguments: { tab: activeTab, collection: state.assets.collection },
  });
  if (res?.structuredContent) await hydrateFromPayload(res.structuredContent);
}

// ============================================================================
// UI EVENT LISTENERS
// ============================================================================

el.tabs.forEach((btn) => btn.addEventListener('click', () => switchTab(btn.dataset.tab)));
el.btnRefresh.addEventListener('click', async () => { await bootstrap(); showToast('Vault refreshed'); });
el.btnMobileBack.addEventListener('click', () => el.splitView.classList.remove('showing-detail'));
el.btnGalleryBack.addEventListener('click', closeAssetDetail);

el.searchInput.addEventListener('input', () => {
  clearTimeout(searchDebounce);
  const val = el.searchInput.value;
  searchDebounce = setTimeout(() => {
    state[activeTab].query = val;
    if (activeTab === 'memory') fetchMemoryList(true);
    else { closeAssetDetail(); fetchAssetList(); }
  }, 180);
});

el.memScope.addEventListener('change', () => { state.memory.scope = el.memScope.value; fetchMemoryList(true); });
el.btnMemHidePrivate?.addEventListener('click', () => {
  state.memory.hidePrivate = !state.memory.hidePrivate;
  syncFilterVisibility();
  renderMemoryList();
  if (state.memory.viewMode === 'constellation') openConstellation();
});
el.btnMemConstellation?.addEventListener('click', () => {
  if (state.memory.viewMode === 'constellation') {
    state.memory.viewMode = 'list';
    stopConstellationOrbit();
    syncFilterVisibility();
  } else {
    openConstellation();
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
el.btnConstZoomIn?.addEventListener('click', () => { constState.camDist = Math.max(220, constState.camDist * 0.84); drawConstellation(); });
el.btnConstZoomOut?.addEventListener('click', () => { constState.camDist = Math.min(1150, constState.camDist * 1.18); drawConstellation(); });
el.btnConstReset?.addEventListener('click', () => {
  constState.yaw = 0.45;
  constState.pitch = 0.25;
  constState.camDist = 560;
  constState.panX = 0;
  constState.panY = 0;
  drawConstellation();
});

el.btnBlurPrivate.addEventListener('click', () => {
  blurPrivate = !blurPrivate;
  el.btnBlurPrivate.classList.toggle('active', blurPrivate);
  el.galleryView.classList.toggle('blur-private', blurPrivate);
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
  if (!overview) el.listMeta.textContent = 'Opening Agent Vault…';
};
app.ontoolresult = (result) => {
  if (result?.structuredContent) hydrateFromPayload(result.structuredContent);
};
app.onhostcontextchanged = (ctx) => applyTheme(ctx);

async function boot() {
  try {
    await app.connect();
    hostCaps = app.getHostCapabilities() || {};
    applyTheme(app.getHostContext());
    if (!overview) await bootstrap();
  } catch (err) {
    el.readerContent.innerHTML = `<div class="reader-empty"><p>MCP App connection error: ${escapeHtml(err?.message || err)}</p></div>`;
  }
}

boot();
