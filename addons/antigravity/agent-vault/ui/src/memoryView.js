import {
  app,
  el,
  renderUnconfiguredNotice,
  runSafe,
  runtime,
  showToast,
  state,
  thumbCache,
  updateBadges,
} from './state.js';
import {
  PAGE_SIZE,
  escapeAttr,
  escapeHtml,
  extFromPath,
  formatDate,
  kindBadgeHtml,
  kindIcon,
  renderMarkdown,
  renderMatchBadge,
  roleBadgeHtml,
  safeMediaSrc,
} from './utils.js';

let _callbacks = {
  syncFilterVisibility: () => {},
  stopConstellationOrbit: () => {},
  openConstellation: async () => {},
  crossFilterTagToAssets: async () => {},
  jumpToAsset: async () => {},
};

export function configureMemoryView(callbacks) {
  _callbacks = { ..._callbacks, ...callbacks };
}

export function renderMemoryTagsRibbon() {
  if (!el.memoryTagsRibbon) return;
  const isVisible = runtime.activeTab === 'memory' && state.memory.viewMode === 'list';
  const tags = state.memory.topTags || [];
  const activeTag = state.memory.tag;
  if (!isVisible || (!tags.length && !activeTag)) {
    el.memoryTagsRibbon.classList.add('hidden');
    return;
  }
  el.memoryTagsRibbon.classList.remove('hidden');
  el.memoryTagsRibbon.innerHTML = '';

  const lbl = document.createElement('span');
  lbl.className = 'ribbon-label';
  lbl.textContent = 'Tags';
  el.memoryTagsRibbon.appendChild(lbl);

  if (activeTag) {
    const clearBtn = document.createElement('button');
    clearBtn.className = 'pill-clear';
    clearBtn.type = 'button';
    clearBtn.textContent = `#${activeTag} ×`;
    clearBtn.title = 'Clear tag filter';
    clearBtn.addEventListener('click', () => runSafe('Filter failed', () => {
      state.memory.tag = '';
      return fetchMemoryList(true);
    }));
    el.memoryTagsRibbon.appendChild(clearBtn);

    const crossBtn = document.createElement('button');
    crossBtn.className = 'facet-chip cross-btn';
    crossBtn.type = 'button';
    crossBtn.textContent = '→ Assets';
    crossBtn.title = `Filter Assets by #${activeTag}`;
    crossBtn.addEventListener('click', () => runSafe('Cross-filter failed', () => _callbacks.crossFilterTagToAssets(activeTag)));
    el.memoryTagsRibbon.appendChild(crossBtn);
  }

  for (const t of tags.slice(0, 18)) {
    if (t.tag === activeTag) continue;
    const chip = document.createElement('button');
    chip.className = 'facet-chip';
    chip.type = 'button';
    chip.textContent = t.count > 0 ? `#${t.tag} (${t.count})` : `#${t.tag}`;
    chip.addEventListener('click', () => runSafe('Filter failed', () => {
      state.memory.tag = t.tag;
      return fetchMemoryList(true);
    }));
    el.memoryTagsRibbon.appendChild(chip);
  }
}

export function renderMemoryFilters() {
  const { scopes, scope } = state.memory;
  el.memScope.innerHTML = '<option value="all">All scopes</option>';
  for (const s of scopes) {
    const opt = document.createElement('option');
    opt.value = s.scope;
    opt.textContent = `${s.scope} (${s.count})`;
    if (s.scope === scope) opt.selected = true;
    el.memScope.appendChild(opt);
  }
  el.btnMemIncludeHistory?.classList.toggle('active', state.memory.includeHistory);
  renderMemoryTagsRibbon();
}

export function highlightSelectedMemoryCard(uid) {
  el.itemsList.querySelectorAll('.item-card[data-uid]').forEach((card) => {
    card.classList.toggle('active', card.dataset.uid === uid);
  });
}

function visibilityBadgeHtml(visibility) {
  const vis = String(visibility || 'private').toLowerCase();
  if (vis === 'public') return '<span class="vis-badge vis-public">🌐 Public</span>';
  if (vis === 'shared') return '<span class="vis-badge vis-shared">👥 Shared</span>';
  return '';
}

function updateMemoryMeta(visibleCount) {
  const { items, degraded, includeHistory, tag, totalAvailable } = state.memory;
  const countText = totalAvailable > items.length
    ? `${visibleCount} of ${totalAvailable} memories`
    : `${visibleCount} memories`;
  el.listMeta.textContent = countText
    + (tag ? ` · #${tag}` : '')
    + (includeHistory ? ' · incl. history' : '')
    + (degraded ? ' · lexical fallback' : '');
}

function buildMemoryCard(mem, hasQuery) {
  const card = document.createElement('div');
  const isSuperseded = mem.status === 'superseded';
  card.className = `item-card scope-accent${isSuperseded ? ' status-superseded' : ''}${mem.uid === state.memory.selectedUid ? ' active' : ''}`;
  card.dataset.uid = mem.uid;

  const visBadge = visibilityBadgeHtml(mem.visibility);
  const statusBadge = isSuperseded ? '<span class="status-badge superseded">superseded</span>' : '';
  const matchBadge = renderMatchBadge(mem, hasQuery);
  const memTags = Array.isArray(mem.tags) ? mem.tags.slice(0, 4) : [];
  const tagsHtml = memTags.length
    ? `<div class="card-tags">${memTags.map((t) => `<span class="mini-tag clickable${state.memory.tag === t ? ' active' : ''}" data-card-tag="${escapeAttr(t)}">#${escapeHtml(t)}</span>`).join('')}</div>`
    : '';
  card.innerHTML = `
    <div class="card-top"><span class="card-badges-inline"><span class="card-scope accent">${escapeHtml(mem.scope)}</span>${statusBadge}${visBadge}${matchBadge}</span><span>${escapeHtml(formatDate(mem.ts))}</span></div>
    <div class="card-title">${escapeHtml(mem.title)}</div>
    ${mem.excerpt ? `<div class="card-excerpt">${escapeHtml(mem.excerpt)}</div>` : ''}
    ${tagsHtml}
  `;
  card.querySelectorAll('[data-card-tag]').forEach((chip) => {
    chip.addEventListener('click', (e) => {
      e.stopPropagation();
      const t = chip.dataset.cardTag;
      state.memory.tag = state.memory.tag === t ? '' : t;
      runSafe('Filter failed', () => fetchMemoryList(true));
    });
  });
  card.addEventListener('click', () => runSafe('Load memory failed', () => openMemory(mem.uid)));
  return card;
}

function appendMemoryLoadMoreButton() {
  el.itemsList.querySelector('.load-more-wrap')?.remove();
  if (!state.memory.hasMore) return;
  const wrap = document.createElement('div');
  wrap.className = 'load-more-wrap';
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'load-more-btn';
  const remaining = Math.max(0, state.memory.totalAvailable - state.memory.items.length);
  btn.textContent = state.memory.loadingMore
    ? 'Loading…'
    : remaining > 0
      ? `Load more (${remaining} remaining)`
      : 'Load more';
  btn.disabled = state.memory.loadingMore;
  btn.addEventListener('click', () => runSafe('Load more failed', () => fetchMemoryList(false, true)));
  wrap.appendChild(btn);
  el.itemsList.appendChild(wrap);
}

export function renderMemoryList() {
  const { items, query } = state.memory;
  const visible = items;
  const hasQuery = Boolean(query && query.trim());
  updateMemoryMeta(visible.length);
  el.itemsList.innerHTML = '';
  if (!visible.length) {
    el.itemsList.innerHTML = '<div class="reader-empty"><p>No matching memories found.</p></div>';
    return;
  }
  const frag = document.createDocumentFragment();
  for (const mem of visible) {
    frag.appendChild(buildMemoryCard(mem, hasQuery));
  }
  el.itemsList.appendChild(frag);
  appendMemoryLoadMoreButton();
}

async function loadLinkedAssetThumbs(uids) {
  const missing = uids.filter((u) => !thumbCache.has(u));
  if (!missing.length) return;
  try {
    const res = await app.callServerTool({
      name: 'agent_vault_asset_thumbs',
      arguments: { uids: missing },
    });
    const map = res?.structuredContent?.thumbs || {};
    for (const [uid, dataUri] of Object.entries(map)) {
      const safeUri = safeMediaSrc(dataUri);
      if (!safeUri) continue;
      thumbCache.set(uid, safeUri);
      el.readerContent.querySelectorAll(`[data-linked-thumb="${CSS.escape(uid)}"]`).forEach((slot) => {
        const img = document.createElement('img');
        img.src = safeUri;
        img.alt = '';
        slot.replaceWith(img);
      });
    }
  } catch (err) {
    showToast(`Thumbnails unavailable: ${err?.message || err}`);
  }
}

export async function openMemory(uid) {
  if (state.memory.viewMode === 'constellation') {
    state.memory.viewMode = 'list';
    _callbacks.stopConstellationOrbit();
    _callbacks.syncFilterVisibility();
  }
  state.memory.selectedUid = uid;
  // Toggle .active class in place instead of rebuilding all memory cards DOM.
  highlightSelectedMemoryCard(uid);
  el.splitView.classList.add('showing-detail');
  el.readerContent.innerHTML = '<div class="reader-empty"><p>Loading memory…</p></div>';
  try {
    const res = await app.callServerTool({ name: 'agent_vault_memory_get', arguments: { uid } });
    const mem = res?.structuredContent?.memory;
    if (!mem || state.memory.selectedUid !== uid) return;
    state.memory.detail = mem;
    const canCtx = Boolean(runtime.hostCaps.updateModelContext);
    const canMsg = Boolean(runtime.hostCaps.message);
    const isSuperseded = mem.status === 'superseded';
    const hasChain = isSuperseded || Boolean(mem.supersedes_uid) || Boolean(mem.superseded_by_uid);
    const versionBannerHtml = hasChain ? `
      <div class="version-banner${isSuperseded ? '' : ' lineage'}">
        <span>${isSuperseded
          ? '⚠️ <strong>Superseded version</strong> — a newer version of this memory exists.'
          : '↺ <strong>Version lineage</strong> — this memory supersedes an earlier entry.'}</span>
        <div class="version-banner-actions">
          ${mem.supersedes_uid ? `<button class="version-jump-btn" data-jump-mem="${escapeAttr(mem.supersedes_uid)}" type="button">← Previous version</button>` : ''}
          ${mem.superseded_by_uid ? `<button class="version-jump-btn" data-jump-mem="${escapeAttr(mem.superseded_by_uid)}" type="button">Newer version →</button>` : ''}
        </div>
      </div>
    ` : '';

    const memTags = Array.isArray(mem.tags) ? mem.tags : [];
    const heroTagsHtml = memTags.length ? `
      <div class="hero-meta-row">
        ${memTags.map((t) => `<button class="facet-chip${state.memory.tag === t ? ' active' : ''}" data-detail-tag="${escapeAttr(t)}" type="button">#${escapeHtml(t)}</button>`).join('')}
        ${memTags.length === 1 ? `<button class="facet-chip cross-btn" data-cross-assets-tag="${escapeAttr(memTags[0])}" type="button">→ Assets</button>` : ''}
      </div>
    ` : '';

    const linkedAssets = Array.isArray(mem.assets) ? mem.assets : [];
    const thumbCandidates = [];
    const linkedAssetsHtml = linkedAssets.length ? `
      <section class="related-section">
        <div class="related-header">
          <span>📎 Linked assets</span>
          <span class="related-sub">${linkedAssets.length} ${linkedAssets.length === 1 ? 'link' : 'links'}</span>
        </div>
        <div class="linked-assets-grid">
          ${linkedAssets.map((a) => {
            const aKind = a.kind || 'other';
            const cachedRaw = thumbCache.get(a.uid);
            const cached = cachedRaw ? safeMediaSrc(cachedRaw) : '';
            const canThumb = aKind === 'image' || aKind === 'video';
            if (!cached && canThumb) thumbCandidates.push(a.uid);
            const thumbHtml = cached
              ? `<img src="${escapeAttr(cached)}" alt="${escapeAttr(a.title)}" />`
              : `<div class="kind-placeholder" ${canThumb ? `data-linked-thumb="${escapeAttr(a.uid)}"` : ''}><span class="kind-placeholder-icon">${kindIcon(aKind)}</span>${extFromPath(a.primary_rel_path) ? `<span class="kind-placeholder-ext">${escapeHtml(extFromPath(a.primary_rel_path))}</span>` : ''}</div>`;
            return `
              <button class="linked-asset-card" data-jump-asset="${escapeAttr(a.uid)}" type="button">
                <div class="linked-asset-thumb">${thumbHtml}</div>
                <div class="linked-asset-body">
                  <div class="card-badges-inline">
                    ${roleBadgeHtml(a.role)}
                    ${kindBadgeHtml(aKind)}
                    ${a.visibility === 'private' ? '<span class="priv-badge">🔒</span>' : visibilityBadgeHtml(a.visibility)}
                  </div>
                  <div class="linked-asset-title">${escapeHtml(a.title)}</div>
                  <div class="related-top"><span>${escapeHtml(formatDate(a.ts))}</span></div>
                </div>
              </button>
            `;
          }).join('')}
        </div>
      </section>
    ` : '';

    const relatedList = Array.isArray(mem.related) ? mem.related : [];
    const relatedHtml = relatedList.length ? `
      <section class="related-section">
        <div class="related-header">
          <span>🌌 Semantically connected</span>
          <span class="related-sub">${mem.related_source === 'graph' ? 'kNN graph' : 'Live similarity'} · ${relatedList.length} links</span>
        </div>
        <div class="related-grid">
          ${relatedList.map((r) => `
            <button class="related-card" data-rel-uid="${escapeAttr(r.uid)}" type="button">
              <div class="related-top">
                <span>${escapeHtml(r.scope)} · ${escapeHtml(formatDate(r.ts))}</span>
                <span class="related-sim">${Math.round((r.similarity || 0) * 100)}%</span>
              </div>
              <div class="related-title">${escapeHtml(r.title)}</div>
            </button>
          `).join('')}
        </div>
      </section>
    ` : '';

    el.readerContent.innerHTML = `
      ${versionBannerHtml}
      <div class="doc-hero theme-accent">
        <div class="hero-eyebrow">
          <span class="card-badges-inline">
            <span class="pill pill-accent">${escapeHtml(mem.scope)}</span>
            ${isSuperseded ? '<span class="status-badge superseded">superseded</span>' : ''}
            ${visibilityBadgeHtml(mem.visibility)}
          </span>
          <span>${escapeHtml(formatDate(mem.ts))}</span>
        </div>
        <h1 class="hero-title">${escapeHtml(mem.title)}</h1>
        ${heroTagsHtml}
      </div>
      ${(canCtx || canMsg) ? `<div class="action-bar">${canCtx ? '<button class="action-btn" id="btn-cite-mem">📎 Cite in next message</button>' : ''}${canMsg ? '<button class="action-btn primary" id="btn-ask-mem">💬 Discuss in chat</button>' : ''}</div>` : ''}
      <article class="prose">${renderMarkdown(mem.body)}</article>
      ${linkedAssetsHtml}
      ${relatedHtml}
      <div class="doc-footer">uid: ${escapeHtml(mem.uid)} · status: ${escapeHtml(mem.status || 'active')} · src: ${escapeHtml(mem.src || 'mcp')} · sha256: ${escapeHtml(mem.sha256)}</div>
      <div class="nav-row">
        ${mem.prev ? `<button class="nav-btn" id="btn-prev-mem">← ${escapeHtml(mem.prev.title)}</button>` : '<span></span>'}
        ${mem.next ? `<button class="nav-btn" id="btn-next-mem">${escapeHtml(mem.next.title)} →</button>` : '<span></span>'}
      </div>
    `;

    el.readerContent.querySelectorAll('[data-jump-mem]').forEach((btn) => {
      btn.addEventListener('click', () => runSafe('Load memory failed', () => openMemory(btn.dataset.jumpMem)));
    });
    el.readerContent.querySelectorAll('[data-detail-tag]').forEach((btn) => {
      btn.addEventListener('click', () => runSafe('Filter failed', () => {
        state.memory.tag = btn.dataset.detailTag;
        return fetchMemoryList(true);
      }));
    });
    el.readerContent.querySelectorAll('[data-cross-assets-tag]').forEach((btn) => {
      btn.addEventListener('click', () => runSafe('Cross-filter failed', () => _callbacks.crossFilterTagToAssets(btn.dataset.crossAssetsTag)));
    });
    el.readerContent.querySelectorAll('[data-jump-asset]').forEach((btn) => {
      btn.addEventListener('click', () => runSafe('Open asset failed', () => _callbacks.jumpToAsset(btn.dataset.jumpAsset)));
    });
    el.readerContent.querySelectorAll('.related-card').forEach((btn) => {
      btn.addEventListener('click', () => runSafe('Load memory failed', () => openMemory(btn.dataset.relUid)));
    });
    document.getElementById('btn-prev-mem')?.addEventListener('click', () => runSafe('Load memory failed', () => openMemory(mem.prev.uid)));
    document.getElementById('btn-next-mem')?.addEventListener('click', () => runSafe('Load memory failed', () => openMemory(mem.next.uid)));
    document.getElementById('btn-cite-mem')?.addEventListener('click', () => runSafe('Cite failed', async () => {
      const tagsLine = memTags.length ? `\nTags: ${memTags.join(', ')}` : '';
      const statusLine = isSuperseded ? `\nStatus: superseded${mem.superseded_by_uid ? ` (by ${mem.superseded_by_uid})` : ''}` : '';
      const text = `[Agent Vault Memory · ${mem.uid} · ${mem.ts}]\nScope: ${mem.scope}${statusLine}${tagsLine}\nTitle: ${mem.title}\n\n${mem.body}`;
      await app.updateModelContext({ content: [{ type: 'text', text }] });
      showToast('Memory attached to your next message');
    }));
    document.getElementById('btn-ask-mem')?.addEventListener('click', () => runSafe('Send failed', async () => {
      const msg = `Let's review this Agent Vault memory: "${mem.title}" (uid ${mem.uid}, scope ${mem.scope}).`;
      await app.sendMessage({ role: 'user', content: [{ type: 'text', text: msg }] });
      showToast('Sent to chat');
    }));

    if (thumbCandidates.length) {
      loadLinkedAssetThumbs(thumbCandidates);
    }
  } catch (err) {
    el.readerContent.innerHTML = `<div class="reader-empty"><p>Error: ${escapeHtml(err?.message || err)}</p></div>`;
    showToast(`Error loading memory: ${err?.message || err}`);
  }
}

export async function fetchMemoryList(autoSelect = false, append = false) {
  if (!runtime.configured) {
    renderUnconfiguredNotice(runtime.configError);
    return;
  }
  if (append && (state.memory.loadingMore || !state.memory.hasMore)) return;

  const nextOffset = append ? state.memory.offset : 0;
  if (append) {
    state.memory.loadingMore = true;
    appendMemoryLoadMoreButton();
  }

  try {
    const res = await app.callServerTool({
      name: 'agent_vault_memory_list',
      arguments: {
        scope: state.memory.scope,
        tag: state.memory.tag,
        query: state.memory.query,
        limit: PAGE_SIZE,
        offset: nextOffset,
        include_superseded: state.memory.includeHistory,
      },
    });
    const data = res?.structuredContent;
    if (!data) return;
    const incoming = data.memories || [];
    if (append) {
      const seen = new Set(state.memory.items.map((x) => x.uid));
      const fresh = incoming.filter((x) => !seen.has(x.uid));
      state.memory.items = state.memory.items.concat(fresh);
      state.memory.offset = nextOffset + incoming.length;
    } else {
      state.memory.items = incoming;
      state.memory.offset = incoming.length;
      if (Array.isArray(data.scopes) && data.scopes.length) state.memory.scopes = data.scopes;
      if (Array.isArray(data.top_tags) && data.top_tags.length) state.memory.topTags = data.top_tags;
    }
    state.memory.totalAvailable = data.total_available ?? data.total ?? state.memory.items.length;
    state.memory.hasMore = Boolean(data.has_more);
    state.memory.degraded = data.degraded || null;
    if (!append && !state.memory.query.trim() && state.memory.scope === 'all' && !state.memory.tag && !state.memory.includeHistory) {
      runtime.overview = runtime.overview || { memory: { total: 0 }, assets: { total: 0, kinds: {} } };
      runtime.overview.memory = { ...(runtime.overview.memory || {}), total: state.memory.totalAvailable };
      updateBadges();
    }
  } catch (err) {
    showToast(`Failed loading memories: ${err?.message || err}`);
    return;
  } finally {
    state.memory.loadingMore = false;
  }

  if (append) {
    renderMemoryList();
    return;
  }

  renderMemoryFilters();
  renderMemoryList();
  if (state.memory.viewMode === 'constellation') {
    await _callbacks.openConstellation();
    return;
  }
  if (autoSelect && state.memory.items.length) {
    const visible = state.memory.items;
    if (visible.length) {
      const target = state.memory.selectedUid && visible.some((x) => x.uid === state.memory.selectedUid)
        ? state.memory.selectedUid
        : visible[0].uid;
      await openMemory(target);
    }
  }
}
