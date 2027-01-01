import {
  app,
  copyTextFallback,
  el,
  fullMediaCache,
  renderUnconfiguredNotice,
  runSafe,
  runtime,
  showToast,
  state,
  textPreviewCache,
  thumbCache,
} from './state.js';
import {
  KIND_ORDER,
  PAGE_SIZE,
  escapeAttr,
  escapeHtml,
  formatBytes,
  formatDate,
  kindBadgeHtml,
  kindIcon,
  kindLabel,
  renderMarkdown,
  renderMatchBadge,
  roleBadgeHtml,
  safeMediaSrc,
} from './utils.js';

let _callbacks = {
  crossFilterTagToMemory: async () => {},
  jumpToMemory: async () => {},
};

export function configureAssetsView(callbacks) {
  _callbacks = { ..._callbacks, ...callbacks };
}

export function renderAssetKindRibbon() {
  if (!el.assetKindRibbon) return;
  if (runtime.activeTab !== 'assets') {
    el.assetKindRibbon.classList.add('hidden');
    return;
  }
  el.assetKindRibbon.classList.remove('hidden');
  const countMap = new Map();
  const ovKinds = runtime.overview?.assets?.kinds || {};
  for (const [k, v] of Object.entries(ovKinds)) countMap.set(k, Number(v) || 0);
  if (!countMap.size) {
    for (const entry of state.assets.kinds || []) {
      countMap.set(entry.kind, Number(entry.count) || 0);
    }
  }

  el.assetKindRibbon.innerHTML = '';
  const lbl = document.createElement('span');
  lbl.className = 'ribbon-label';
  lbl.textContent = 'Kind';
  el.assetKindRibbon.appendChild(lbl);

  const allBtn = document.createElement('button');
  allBtn.className = `facet-chip${state.assets.kind === 'all' ? ' active' : ''}`;
  allBtn.type = 'button';
  allBtn.textContent = 'All';
  allBtn.addEventListener('click', () => runSafe('Filter failed', () => {
    state.assets.kind = 'all';
    closeAssetDetail();
    return fetchAssetList();
  }));
  el.assetKindRibbon.appendChild(allBtn);

  for (const k of KIND_ORDER) {
    const count = countMap.get(k) || 0;
    const btn = document.createElement('button');
    btn.className = `facet-chip${state.assets.kind === k ? ' active' : ''}`;
    btn.type = 'button';
    btn.textContent = count > 0 ? `${kindIcon(k)} ${kindLabel(k)} (${count})` : `${kindIcon(k)} ${kindLabel(k)}`;
    btn.addEventListener('click', () => runSafe('Filter failed', () => {
      state.assets.kind = state.assets.kind === k ? 'all' : k;
      closeAssetDetail();
      return fetchAssetList();
    }));
    el.assetKindRibbon.appendChild(btn);
  }
}

export function renderAssetTagRibbon() {
  if (!el.assetTagRibbon) return;
  const activeTag = state.assets.tag;
  if (runtime.activeTab !== 'assets' || !activeTag) {
    el.assetTagRibbon.classList.add('hidden');
    return;
  }
  el.assetTagRibbon.classList.remove('hidden');
  el.assetTagRibbon.innerHTML = '';

  const lbl = document.createElement('span');
  lbl.className = 'ribbon-label';
  lbl.textContent = 'Tag';
  el.assetTagRibbon.appendChild(lbl);

  const clearBtn = document.createElement('button');
  clearBtn.className = 'pill-clear';
  clearBtn.type = 'button';
  clearBtn.textContent = `#${activeTag} ×`;
  clearBtn.title = 'Clear tag filter';
  clearBtn.addEventListener('click', () => runSafe('Filter failed', () => {
    state.assets.tag = '';
    closeAssetDetail();
    return fetchAssetList();
  }));
  el.assetTagRibbon.appendChild(clearBtn);

  const crossBtn = document.createElement('button');
  crossBtn.className = 'facet-chip cross-btn';
  crossBtn.type = 'button';
  crossBtn.textContent = '→ Memory';
  crossBtn.title = `Filter Memory by #${activeTag}`;
  crossBtn.addEventListener('click', () => runSafe('Cross-filter failed', () => _callbacks.crossFilterTagToMemory(activeTag)));
  el.assetTagRibbon.appendChild(crossBtn);
}

export function renderAssetFilters() {
  const ovCols = runtime.overview?.assets?.collections || {};
  const colSet = new Set(Object.keys(ovCols));
  for (const c of state.assets.collections || []) {
    if (c.collection) colSet.add(c.collection);
  }
  if (state.assets.collection !== 'all') colSet.add(state.assets.collection);
  const colNames = [...colSet].sort();

  el.assetColSeg.innerHTML = '';
  const allBtn = document.createElement('button');
  allBtn.className = `seg-btn${state.assets.collection === 'all' ? ' active' : ''}`;
  allBtn.dataset.col = 'all';
  allBtn.textContent = 'All';
  allBtn.addEventListener('click', () => runSafe('Filter failed', () => {
    state.assets.collection = 'all';
    closeAssetDetail();
    return fetchAssetList();
  }));
  el.assetColSeg.appendChild(allBtn);

  for (const col of colNames) {
    const btn = document.createElement('button');
    const isPriv = col.toLowerCase() === 'private';
    btn.className = `seg-btn${isPriv ? ' seg-private' : ' seg-accent'}${state.assets.collection === col ? ' active' : ''}`;
    btn.dataset.col = col;
    btn.textContent = isPriv ? `🔒 ${col}` : col;
    btn.addEventListener('click', () => runSafe('Filter failed', () => {
      state.assets.collection = col;
      closeAssetDetail();
      return fetchAssetList();
    }));
    el.assetColSeg.appendChild(btn);
  }

  el.btnBlurPrivate.classList.toggle('active', runtime.blurPrivate);
  el.galleryView.classList.toggle('blur-private', runtime.blurPrivate);
  renderAssetKindRibbon();
  renderAssetTagRibbon();
}

function appendAssetLoadMoreButton() {
  el.galleryGrid.querySelector('.load-more-wrap')?.remove();
  if (!state.assets.hasMore) return;
  const wrap = document.createElement('div');
  wrap.className = 'load-more-wrap';
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'load-more-btn';
  const remaining = Math.max(0, state.assets.totalAvailable - state.assets.items.length);
  btn.textContent = state.assets.loadingMore
    ? 'Loading…'
    : remaining > 0
      ? `Load more (${remaining} remaining)`
      : 'Load more';
  btn.disabled = state.assets.loadingMore;
  btn.addEventListener('click', () => runSafe('Load more failed', () => fetchAssetList(true)));
  wrap.appendChild(btn);
  el.galleryGrid.appendChild(wrap);
}

function isEntryPrivate(entry) {
  if (entry?.visibility) return String(entry.visibility).toLowerCase() === 'private';
  return String(entry?.collection || '').toLowerCase() === 'private';
}

function visibilityBadgeHtml(visibility) {
  const vis = String(visibility || 'private').toLowerCase();
  if (vis === 'public') return '<span class="vis-badge vis-public">🌐 Public</span>';
  if (vis === 'shared') return '<span class="vis-badge vis-shared">👥 Shared</span>';
  return '<span class="priv-badge">🔒 Private</span>';
}

export function renderAssetGrid() {
  const { items, query, degraded, kind, tag, totalAvailable } = state.assets;
  const ov = runtime.overview?.assets;
  const hasQuery = Boolean(query && query.trim());
  const colBreakdown = ov?.collections
    ? Object.entries(ov.collections).map(([k, v]) => `${v} ${k}`).join(' · ')
    : '';
  const countText = totalAvailable > items.length
    ? `${items.length} of ${totalAvailable} assets`
    : `${items.length} assets`;
  el.galleryMeta.textContent = countText
    + (kind && kind !== 'all' ? ` · ${kind}` : '')
    + (tag ? ` · #${tag}` : '')
    + (colBreakdown ? ` · ${colBreakdown}` : '')
    + (degraded ? ' · lexical fallback' : '');
  el.galleryGrid.innerHTML = '';

  if (!items.length) {
    el.galleryGrid.innerHTML = '<div class="reader-empty"><p>No assets found for this filter.</p></div>';
    return;
  }

  const missingUids = [];
  const frag = document.createDocumentFragment();

  for (const entry of items) {
    const card = document.createElement('div');
    const isPriv = isEntryPrivate(entry);
    const entryKind = entry.kind || 'other';
    const canThumb = entryKind === 'image' || entryKind === 'video';
    card.className = `gal-card col-${isPriv ? 'private' : escapeAttr(entry.collection)}`;
    card.dataset.uid = entry.uid;

    const colBadge = isPriv
      ? `<span class="gal-badge gal-badge-private">🔒 ${escapeHtml(entry.collection)}</span>`
      : `<span class="gal-badge gal-badge-public">${escapeHtml(entry.collection)}</span>`;

    const rightBadges = [];
    if (entryKind !== 'image') rightBadges.push(`<span class="gal-badge">${kindIcon(entryKind)} ${escapeHtml(entryKind)}</span>`);
    if (entry.media_count > 1) rightBadges.push(`<span class="gal-badge">+${entry.media_count - 1}</span>`);
    const matchBadge = renderMatchBadge(entry, hasQuery);

    const cachedRaw = canThumb ? thumbCache.get(entry.uid) : null;
    const cachedThumb = cachedRaw ? safeMediaSrc(cachedRaw) : '';
    if (canThumb && !cachedThumb) missingUids.push(entry.uid);

    const thumbHtml = cachedThumb
      ? `<img src="${escapeAttr(cachedThumb)}" alt="${escapeAttr(entry.title)}" />`
      : canThumb
        ? `<div class="gal-thumb-placeholder" data-thumb-slot="${escapeAttr(entry.uid)}">${kindIcon(entryKind)}</div>`
        : `<div class="kind-placeholder"><span class="kind-placeholder-icon">${kindIcon(entryKind)}</span><span class="kind-placeholder-ext">${escapeHtml(entryKind.toUpperCase())}</span></div>`;

    const tags = Array.isArray(entry.tags) ? entry.tags.slice(0, 3) : [];
    const tagsHtml = tags.length
      ? `<div class="card-tags">${tags.map((t) => `<span class="mini-tag clickable${state.assets.tag === t ? ' active' : ''}" data-asset-tag="${escapeAttr(t)}">#${escapeHtml(t)}</span>`).join('')}</div>`
      : '';

    card.innerHTML = `
      <div class="gal-thumb-wrap">
        ${thumbHtml}
        <div class="gal-badges">
          ${colBadge}
          <span class="card-badges-inline">${rightBadges.join('')}</span>
        </div>
      </div>
      <div class="gal-card-body">
        <div class="gal-card-date">${escapeHtml(formatDate(entry.ts))} ${matchBadge}</div>
        <div class="gal-card-title">${escapeHtml(entry.title)}</div>
        ${tagsHtml}
      </div>
    `;
    card.querySelectorAll('[data-asset-tag]').forEach((chip) => {
      chip.addEventListener('click', (e) => {
        e.stopPropagation();
        const t = chip.dataset.assetTag;
        state.assets.tag = state.assets.tag === t ? '' : t;
        runSafe('Filter failed', () => fetchAssetList());
      });
    });
    card.addEventListener('click', () => runSafe('Open asset failed', () => openAssetEntry(entry.uid)));
    frag.appendChild(card);
  }
  el.galleryGrid.appendChild(frag);
  appendAssetLoadMoreButton();

  if (runtime.thumbObserver) {
    runtime.thumbObserver.disconnect();
    runtime.thumbObserver = null;
  }
  runtime.thumbQueue.clear();
  clearTimeout(runtime.thumbFlushTimer);
  const gen = ++runtime.thumbLoadGen;

  if (missingUids.length) {
    if (typeof IntersectionObserver !== 'undefined') {
      const flushThumbs = () => {
        if (gen !== runtime.thumbLoadGen || !runtime.thumbQueue.size) return;
        const batch = [...runtime.thumbQueue];
        runtime.thumbQueue.clear();
        loadThumbsInBatches(batch, gen, 6);
      };
      runtime.thumbObserver = new IntersectionObserver(
        (obsEntries) => {
          if (gen !== runtime.thumbLoadGen) return;
          let added = false;
          for (const oe of obsEntries) {
            if (!oe.isIntersecting) continue;
            const slot = oe.target;
            runtime.thumbObserver?.unobserve(slot);
            const uid = slot.dataset.thumbSlot;
            if (uid && !thumbCache.has(uid)) {
              runtime.thumbQueue.add(uid);
              added = true;
            }
          }
          if (added) {
            clearTimeout(runtime.thumbFlushTimer);
            runtime.thumbFlushTimer = setTimeout(flushThumbs, 40);
          }
        },
        { rootMargin: '250px', threshold: 0.01 },
      );
      el.galleryGrid.querySelectorAll('[data-thumb-slot]').forEach((slot) => runtime.thumbObserver.observe(slot));
    } else {
      loadThumbsInBatches(missingUids.slice(0, 12), gen, 6);
    }
  }
}

async function loadThumbsInBatches(uids, gen, batchSize = 6) {
  for (let i = 0; i < uids.length; i += batchSize) {
    if (gen !== runtime.thumbLoadGen) return;
    const chunk = uids.slice(i, i + batchSize);
    try {
      const res = await app.callServerTool({
        name: 'agent_vault_asset_thumbs',
        arguments: { uids: chunk },
      });
      if (gen !== runtime.thumbLoadGen) return;
      const map = res?.structuredContent?.thumbs || {};
      for (const [uid, dataUri] of Object.entries(map)) {
        const safeUri = safeMediaSrc(dataUri);
        if (!safeUri) continue;
        thumbCache.set(uid, safeUri);
        const slot = el.galleryGrid.querySelector(`[data-thumb-slot="${CSS.escape(uid)}"]`);
        if (slot) {
          const img = document.createElement('img');
          img.src = safeUri;
          img.alt = '';
          slot.replaceWith(img);
        }
      }
    } catch (err) {
      showToast(`Thumbnail batch error: ${err?.message || err}`);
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

async function fetchTextPreview(mediaItem) {
  const key = `${mediaItem.media_id}|${mediaItem.sha256 || ''}|${mediaItem.rel_path}`;
  if (textPreviewCache.has(key)) return textPreviewCache.get(key);
  const res = await app.callServerTool({
    name: 'agent_vault_asset_preview_text',
    arguments: {
      media_id: Number(mediaItem.media_id),
      rel_path: mediaItem.rel_path,
      sha256: mediaItem.sha256 || '',
      max_bytes: 32768,
    },
  });
  const data = res?.structuredContent || null;
  if (data) textPreviewCache.set(key, data);
  return data;
}

export async function openAssetEntry(uid) {
  state.assets.selectedUid = uid;
  state.assets.activeMediaIdx = 0;
  el.galleryGridPanel.classList.add('hidden');
  el.galleryDetailPanel.classList.remove('hidden');
  el.galleryDetailBody.innerHTML = '<div class="reader-empty"><p>Loading asset…</p></div>';

  try {
    const res = await app.callServerTool({ name: 'agent_vault_asset_get', arguments: { uid } });
    const entry = res?.structuredContent?.entry;
    if (!entry || state.assets.selectedUid !== uid) return;
    state.assets.detail = entry;
    await renderAssetDetail(entry);
  } catch (err) {
    el.galleryDetailBody.innerHTML = `<div class="reader-empty"><p>Error: ${escapeHtml(err?.message || err)}</p></div>`;
    showToast(`Error loading asset: ${err?.message || err}`);
  }
}

function renderFileMetaCard(box, entry, activeItem, mData, noteMsg = '') {
  const fName = mData?.filename || String(activeItem?.rel_path || '').split('/').pop() || entry.title;
  const fKind = mData?.kind || activeItem?.kind || entry.kind || 'other';
  const sizeStr = formatBytes(mData?.size_bytes ?? activeItem?.size_bytes);
  const mimeStr = mData?.mime_type || activeItem?.mime_type || 'application/octet-stream';
  const dlUrl = safeMediaSrc(mData?.url || '');
  const isActiveType = Boolean(mData?.is_active_type || activeItem?.is_active_type);

  box.classList.remove('is-preview');
  box.innerHTML = `
    <div class="file-meta-card">
      <div class="file-meta-left">
        <span class="file-meta-icon">${kindIcon(fKind)}</span>
        <div class="file-meta-info">
          <div class="file-meta-name">${escapeHtml(fName)}</div>
          <div class="file-meta-sub">${escapeHtml(kindLabel(fKind))} · ${escapeHtml(mimeStr)}${sizeStr ? ` · ${escapeHtml(sizeStr)}` : ''}</div>
          ${activeItem?.sha256 ? `<div class="file-meta-sub" style="font-family:var(--font-mono)">sha256: ${escapeHtml(activeItem.sha256.slice(0, 16))}…</div>` : ''}
          ${isActiveType ? '<div style="margin-top:4px"><span class="active-type-badge">Active file type · forced safe download</span></div>' : ''}
          ${noteMsg ? `<div class="file-meta-sub" style="margin-top:4px;color:var(--amber)">${escapeHtml(noteMsg)}</div>` : ''}
        </div>
      </div>
      ${dlUrl ? `
        <div class="code-preview-actions">
          <a class="action-btn primary safe-download-link" href="${escapeAttr(dlUrl)}" download="${escapeAttr(fName)}" rel="noopener noreferrer">⬇ Download</a>
          <button class="action-btn" id="btn-copy-dl-url" type="button">📋 Copy URL</button>
        </div>
      ` : ''}
    </div>
  `;
  box.querySelector('#btn-copy-dl-url')?.addEventListener('click', () => copyTextFallback(dlUrl));
}

async function renderAssetDetail(entry) {
  const allMedia = entry.media || [];
  const audioOnlyEntry = allMedia.length > 0 && allMedia.every((m) => m.kind === 'audio' || m.role === 'audio');
  const visualMedia = audioOnlyEntry ? [] : allMedia.filter((m) => m.role !== 'audio' && m.kind !== 'audio');
  const audioMedia = allMedia.filter((m) => m.role === 'audio' || m.kind === 'audio');
  const activeItem = visualMedia[state.assets.activeMediaIdx] || visualMedia[0] || null;
  const isPriv = isEntryPrivate(entry);
  const entryKind = entry.kind || (audioOnlyEntry ? 'audio' : 'other');

  const canCtx = Boolean(runtime.hostCaps.updateModelContext);
  const canMsg = Boolean(runtime.hostCaps.message);

  let initialStageHtml = '';
  if (activeItem) {
    const itemKind = activeItem.kind || entryKind;
    const canThumb = (itemKind === 'image' || itemKind === 'video') && !activeItem.is_active_type;
    const rawThumb = canThumb ? thumbCache.get(entry.uid) : null;
    const initialThumb = rawThumb ? safeMediaSrc(rawThumb) : '';
    if (initialThumb) {
      initialStageHtml = `<img id="stage-active-img" src="${escapeAttr(initialThumb)}" alt="${escapeAttr(entry.title)}" />`;
    } else if (activeItem.previewable_text || itemKind === 'code') {
      initialStageHtml = '<div class="reader-empty"><p>Loading safe text preview…</p></div>';
    } else if (!canThumb) {
      initialStageHtml = `<div class="reader-empty"><div class="empty-glyph">${kindIcon(itemKind)}</div><p>Loading file details…</p></div>`;
    } else {
      initialStageHtml = '<div class="reader-empty"><p>Loading full media…</p></div>';
    }
  }

  const assetTags = Array.isArray(entry.tags) ? entry.tags : [];
  const linkedMemories = Array.isArray(entry.memories) ? entry.memories : [];
  const linkedMemoriesHtml = linkedMemories.length ? `
    <section class="related-section linked-memories-section">
      <div class="related-header">
        <span>🧠 Linked memories</span>
        <span class="related-sub">${linkedMemories.length} ${linkedMemories.length === 1 ? 'link' : 'links'}</span>
      </div>
      <div class="related-grid">
        ${linkedMemories.map((m) => `
          <button class="linked-memory-card${m.status === 'superseded' ? ' is-superseded' : ''}" data-jump-mem="${escapeAttr(m.uid)}" type="button">
            <div class="card-badges-inline">
              ${roleBadgeHtml(m.role)}
              <span class="pill pill-accent">${escapeHtml(m.scope || 'journal')}</span>
              ${m.status === 'superseded' ? '<span class="status-badge superseded">superseded</span>' : ''}
            </div>
            <div class="related-title">${escapeHtml(m.title)}</div>
            <div class="related-top"><span>${escapeHtml(formatDate(m.ts))}</span><span>Open →</span></div>
          </button>
        `).join('')}
      </div>
    </section>
  ` : '';

  el.galleryDetailBody.innerHTML = `
    ${activeItem ? `<div class="stage-media-box" id="stage-media-box">${initialStageHtml}</div>` : ''}

    ${visualMedia.length > 1 ? `
      <div class="media-strip">
        ${visualMedia.map((m, idx) => `
          <button class="media-strip-item${idx === state.assets.activeMediaIdx ? ' active' : ''}" data-midx="${idx}" type="button">
            <span>${kindIcon(m.kind || (m.role === 'video' ? 'video' : 'image'))}</span>
            <span>${escapeHtml(m.label || String(m.rel_path || '').split('/').pop() || `Media ${idx + 1}`)}</span>
          </button>
        `).join('')}
      </div>
    ` : ''}

    <div id="audio-cards-wrap">
      ${audioMedia.map((a, idx) => `
        <div class="audio-card" data-audio-idx="${idx}">
          <span>🎵 <strong>${escapeHtml(a.label || String(a.rel_path || '').split('/').pop() || 'Audio')}</strong></span>
          <span class="meta-loading">Loading audio…</span>
        </div>
      `).join('')}
    </div>

    <div class="doc-hero ${isPriv ? 'theme-private' : 'theme-accent'}">
      <div class="hero-eyebrow">
        <span class="card-badges-inline">
          <span class="pill ${isPriv ? 'pill-private' : 'pill-accent'}">${escapeHtml(entry.collection)}</span>
          ${kindBadgeHtml(entryKind)}
          ${visibilityBadgeHtml(entry.visibility)}
        </span>
        <span>${escapeHtml(formatDate(entry.ts))}</span>
      </div>
      <h1 class="hero-title">${escapeHtml(entry.title)}</h1>
      ${assetTags.length ? `
        <div class="hero-meta-row">
          ${assetTags.map((t) => `<button class="facet-chip${state.assets.tag === t ? ' active' : ''}" data-asset-detail-tag="${escapeAttr(t)}" type="button">#${escapeHtml(t)}</button>`).join('')}
          ${assetTags.length === 1 ? `<button class="facet-chip cross-btn" data-cross-mem-tag="${escapeAttr(assetTags[0])}" type="button">→ Memory</button>` : ''}
        </div>
      ` : ''}
    </div>

    ${(canCtx || canMsg) ? `
      <div class="action-bar">
        ${canCtx ? '<button class="action-btn" id="btn-cite-asset">📎 Cite in next message</button>' : ''}
        ${canMsg ? '<button class="action-btn primary" id="btn-ask-asset">💬 Discuss in chat</button>' : ''}
      </div>
    ` : ''}

    ${entry.description ? `<div class="meta-box"><div class="meta-box-label">Description</div><div class="prose">${renderMarkdown(entry.description)}</div></div>` : ''}

    ${linkedMemoriesHtml}

    <div class="doc-footer">uid: ${escapeHtml(entry.uid)} · kind: ${escapeHtml(entryKind)} · file: ${escapeHtml(activeItem?.rel_path || audioMedia[0]?.rel_path || '')}</div>
  `;

  el.galleryDetailBody.querySelectorAll('.media-strip-item').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Switch media failed', () => {
      state.assets.activeMediaIdx = Number(btn.dataset.midx);
      return renderAssetDetail(entry);
    }));
  });

  el.galleryDetailBody.querySelectorAll('[data-asset-detail-tag]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Filter failed', () => {
      state.assets.tag = btn.dataset.assetDetailTag;
      closeAssetDetail();
      return fetchAssetList();
    }));
  });

  el.galleryDetailBody.querySelectorAll('[data-cross-mem-tag]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Cross-filter failed', () => _callbacks.crossFilterTagToMemory(btn.dataset.crossMemTag)));
  });

  el.galleryDetailBody.querySelectorAll('[data-jump-mem]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Open memory failed', () => _callbacks.jumpToMemory(btn.dataset.jumpMem)));
  });

  document.getElementById('btn-cite-asset')?.addEventListener('click', () => runSafe('Cite failed', async () => {
    const tagsLine = assetTags.length ? `\nTags: ${assetTags.join(', ')}` : '';
    const text = `[Agent Vault Asset · ${entry.collection} · ${entryKind} · ${entry.uid} · ${entry.ts}]${tagsLine}\nTitle: ${entry.title}\n${entry.description || ''}`;
    await app.updateModelContext({ content: [{ type: 'text', text }] });
    showToast('Asset attached to your next message');
  }));

  document.getElementById('btn-ask-asset')?.addEventListener('click', () => runSafe('Send failed', async () => {
    const msg = `Let's look at Agent Vault asset "${entry.title}" (collection ${entry.collection}, kind ${entryKind}, uid ${entry.uid}).`;
    await app.sendMessage({ role: 'user', content: [{ type: 'text', text: msg }] });
    showToast('Sent to chat');
  }));

  if (activeItem) {
    const itemKind = activeItem.kind || entryKind;
    const isTextLike = Boolean(activeItem.previewable_text || itemKind === 'code');
    const isRasterVisual = !activeItem.is_active_type && (itemKind === 'image' || itemKind === 'video');

    if (isTextLike) {
      try {
        const [preview, mData] = await Promise.all([
          fetchTextPreview(activeItem),
          fetchFullMedia(activeItem.descriptor, activeItem.role).catch(() => null),
        ]);
        const box = document.getElementById('stage-media-box');
        if (!box || state.assets.selectedUid !== entry.uid) return;
        if (preview?.ok) {
          box.classList.add('is-preview');
          const dlUrl = safeMediaSrc(mData?.url || '');
          const sizeStr = formatBytes(preview.size_bytes);
          box.innerHTML = `
            <div class="code-preview-header">
              <div class="code-preview-meta">
                <span>${kindIcon(itemKind)}</span>
                <strong>${escapeHtml(preview.filename || activeItem.rel_path)}</strong>
                <span class="pill">${escapeHtml(preview.language || 'text')}</span>
                ${sizeStr ? `<span>${escapeHtml(sizeStr)}</span>` : ''}
                ${preview.is_active_type ? '<span class="active-type-badge">Escaped text preview (safe mode)</span>' : ''}
              </div>
              <div class="code-preview-actions">
                <button class="action-btn" id="btn-copy-preview" type="button">📋 Copy</button>
                ${dlUrl ? `<a class="action-btn safe-download-link" href="${escapeAttr(dlUrl)}" download="${escapeAttr(preview.filename || 'file')}" rel="noopener noreferrer">⬇ Download</a>` : ''}
              </div>
            </div>
            <pre class="code-preview-body"><code>${escapeHtml(preview.text)}</code></pre>
            ${preview.truncated ? `<div class="code-preview-footer">Preview truncated at ${escapeHtml(formatBytes(preview.bytes_read))} of ${escapeHtml(sizeStr)}. Download the file for full contents.</div>` : ''}
          `;
          box.querySelector('#btn-copy-preview')?.addEventListener('click', () => copyTextFallback(preview.text));
        } else {
          renderFileMetaCard(box, entry, activeItem, mData, preview?.error || '');
        }
      } catch (err) {
        const box = document.getElementById('stage-media-box');
        if (box && state.assets.selectedUid === entry.uid) {
          renderFileMetaCard(box, entry, activeItem, null, `Preview unavailable: ${err?.message || err}`);
        }
      }
    } else if (isRasterVisual) {
      try {
        const mData = await fetchFullMedia(activeItem.descriptor, activeItem.role);
        const box = document.getElementById('stage-media-box');
        if (box && mData && state.assets.selectedUid === entry.uid) {
          if (mData.kind === 'video') {
            const videoSrc = safeMediaSrc(mData.url || '');
            const posterSrc = safeMediaSrc(mData.poster || '');
            if (videoSrc) {
              box.innerHTML = `<video src="${escapeAttr(videoSrc)}" ${posterSrc ? `poster="${escapeAttr(posterSrc)}"` : ''} controls playsinline preload="metadata"></video>`;
            } else {
              renderFileMetaCard(box, entry, activeItem, mData, 'Invalid video URL');
            }
          } else if (mData.data_uri) {
            const imgSrc = safeMediaSrc(mData.data_uri);
            if (imgSrc) {
              box.innerHTML = `<img src="${escapeAttr(imgSrc)}" alt="${escapeAttr(activeItem.label || entry.title)}" />`;
            } else {
              renderFileMetaCard(box, entry, activeItem, mData, 'Invalid image data');
            }
          } else {
            renderFileMetaCard(box, entry, activeItem, mData);
          }
        }
      } catch (err) {
        showToast(`Could not load full media: ${err?.message || err}`);
      }
    } else {
      try {
        const mData = await fetchFullMedia(activeItem.descriptor, activeItem.role);
        const box = document.getElementById('stage-media-box');
        if (box && state.assets.selectedUid === entry.uid) {
          renderFileMetaCard(box, entry, activeItem, mData);
        }
      } catch (err) {
        const box = document.getElementById('stage-media-box');
        if (box && state.assets.selectedUid === entry.uid) {
          renderFileMetaCard(box, entry, activeItem, null, `Download unavailable: ${err?.message || err}`);
        }
      }
    }
  }

  for (let idx = 0; idx < audioMedia.length; idx++) {
    const a = audioMedia[idx];
    try {
      const aData = await fetchFullMedia(a.descriptor, 'audio');
      const card = el.galleryDetailBody.querySelector(`[data-audio-idx="${idx}"]`);
      if (card && aData && state.assets.selectedUid === entry.uid) {
        const safeSrc = safeMediaSrc(aData.data_uri || aData.url || '');
        if (safeSrc) {
          card.innerHTML = `<span>🎵 <strong>${escapeHtml(a.label || String(a.rel_path || '').split('/').pop() || 'Audio')}</strong></span><audio src="${escapeAttr(safeSrc)}" controls preload="metadata"></audio>`;
        } else {
          card.innerHTML = `<span>🎵 <strong>${escapeHtml(a.label || 'Audio')}</strong></span><span class="meta-loading">Audio URL unavailable</span>`;
        }
      }
    } catch (err) {
      showToast(`Audio unavailable: ${err?.message || err}`);
    }
  }
}

export function closeAssetDetail() {
  state.assets.selectedUid = null;
  el.galleryDetailPanel.classList.add('hidden');
  el.galleryGridPanel.classList.remove('hidden');
}

export async function fetchAssetList(append = false) {
  if (!runtime.configured) {
    renderUnconfiguredNotice(runtime.configError);
    return;
  }
  if (append && (state.assets.loadingMore || !state.assets.hasMore)) return;

  const nextOffset = append ? state.assets.offset : 0;
  if (append) {
    state.assets.loadingMore = true;
    appendAssetLoadMoreButton();
  }

  try {
    const res = await app.callServerTool({
      name: 'agent_vault_asset_list',
      arguments: {
        collection: state.assets.collection,
        kind: state.assets.kind,
        tag: state.assets.tag,
        query: state.assets.query,
        limit: PAGE_SIZE,
        offset: nextOffset,
      },
    });
    const data = res?.structuredContent;
    if (!data) return;
    const incoming = data.entries || [];
    if (append) {
      const seen = new Set(state.assets.items.map((x) => x.uid));
      const fresh = incoming.filter((x) => !seen.has(x.uid));
      state.assets.items = state.assets.items.concat(fresh);
      state.assets.offset = nextOffset + incoming.length;
    } else {
      state.assets.items = incoming;
      state.assets.offset = incoming.length;
      if (Array.isArray(data.collections) && data.collections.length) state.assets.collections = data.collections;
      if (Array.isArray(data.kinds) && data.kinds.length) state.assets.kinds = data.kinds;
    }
    state.assets.totalAvailable = data.total ?? state.assets.items.length;
    state.assets.hasMore = Boolean(data.has_more);
    state.assets.degraded = data.degraded || null;
  } catch (err) {
    showToast(`Failed loading assets: ${err?.message || err}`);
    return;
  } finally {
    state.assets.loadingMore = false;
  }

  if (!append) renderAssetFilters();
  renderAssetGrid();
}
