import {
  app,
  el,
  runSafe,
  runtime,
  showToast,
} from './state.js';
import { escapeAttr, escapeHtml } from './utils.js';

let _onTaxonomyChanged = async () => {};
let _taxData = { supported: true, scopes: [], tags: [], error: '' };
let _activeTaxTab = 'scopes';
let _editingScope = null;
let _mergingScope = null;
let _confirmDeleteScope = null;
let _editingTag = null;
let _mergingTag = null;
let _confirmDeleteTag = null;
let _eventsBound = false;

export function configureTaxonomyView({ onTaxonomyChanged }) {
  _onTaxonomyChanged = onTaxonomyChanged;
}

function setTaxStatus(msg = '', isError = false) {
  if (!el.taxStatus) return;
  if (!msg) {
    el.taxStatus.classList.add('hidden');
    el.taxStatus.classList.remove('is-error');
    el.taxStatus.textContent = '';
    return;
  }
  el.taxStatus.textContent = String(msg);
  el.taxStatus.classList.remove('hidden');
  el.taxStatus.classList.toggle('is-error', Boolean(isError));
}

function switchTaxTab(tab) {
  _activeTaxTab = tab === 'tags' ? 'tags' : 'scopes';
  el.taxonomyModal?.querySelectorAll('[data-tax-tab]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.taxTab === _activeTaxTab);
  });
  el.taxonomyModal?.querySelectorAll('[data-tax-pane]').forEach((pane) => {
    pane.classList.toggle('hidden', pane.dataset.taxPane !== _activeTaxTab);
  });
}

function clearPendingRowStates() {
  _editingScope = null;
  _mergingScope = null;
  _confirmDeleteScope = null;
  _editingTag = null;
  _mergingTag = null;
  _confirmDeleteTag = null;
}

async function runScopeMutation(args, successMsg) {
  setTaxStatus('Applying change…', false);
  const res = await app.callServerTool({
    name: 'agent_vault_scope_manage',
    arguments: args,
  });
  if (res?.isError) {
    const errText = res?.content?.[0]?.text || 'Scope operation failed';
    setTaxStatus(errText, true);
    return false;
  }
  clearPendingRowStates();
  setTaxStatus(successMsg, false);
  showToast(successMsg);
  await loadTaxonomy();
  await _onTaxonomyChanged();
  return true;
}

async function runTagMutation(args, successMsg) {
  setTaxStatus('Applying change…', false);
  const res = await app.callServerTool({
    name: 'agent_vault_tag_manage',
    arguments: args,
  });
  if (res?.isError) {
    const errText = res?.content?.[0]?.text || 'Tag operation failed';
    setTaxStatus(errText, true);
    return false;
  }
  clearPendingRowStates();
  setTaxStatus(successMsg, false);
  showToast(successMsg);
  await loadTaxonomy();
  await _onTaxonomyChanged();
  return true;
}

function renderScopesList() {
  if (!el.taxScopesList) return;
  const scopes = _taxData.scopes || [];
  if (el.taxScopeForm) el.taxScopeForm.classList.toggle('hidden', !_taxData.supported);
  if (!_taxData.supported) {
    el.taxScopesList.innerHTML = `<div class="reader-empty"><p>${escapeHtml(_taxData.error || 'Server does not support taxonomy management yet.')}</p></div>`;
    return;
  }
  if (!scopes.length) {
    el.taxScopesList.innerHTML = '<div class="reader-empty"><p>No scopes configured yet.</p></div>';
    return;
  }

  el.taxScopesList.innerHTML = scopes.map((s) => {
    const name = String(s.name || '');
    const desc = String(s.description || '');
    const memCount = Number(s.memory_count || 0);
    const isEditing = _editingScope === name;
    const isMerging = _mergingScope === name;
    const isConfirmDel = _confirmDeleteScope === name;
    const targets = scopes.filter((o) => String(o.name) !== name);

    if (isEditing) {
      return `
        <div class="pm-manage-row" data-scope-row="${escapeAttr(name)}">
          <div class="pm-manage-info">
            <div class="pm-manage-title">${escapeHtml(name)}</div>
            <input class="pm-input tax-desc-input" data-edit-scope-input="${escapeAttr(name)}" value="${escapeAttr(desc)}" placeholder="Scope description" maxlength="200" />
          </div>
          <div class="pm-manage-btns">
            <button type="button" class="action-btn primary" data-save-scope="${escapeAttr(name)}">Save</button>
            <button type="button" class="action-btn" data-cancel-scope="1">Cancel</button>
          </div>
        </div>
      `;
    }

    if (isMerging) {
      const opts = targets.map((t) => `<option value="${escapeAttr(t.name)}">${escapeHtml(t.name)}</option>`).join('');
      return `
        <div class="pm-manage-row" data-scope-row="${escapeAttr(name)}">
          <div class="pm-manage-info">
            <div class="pm-manage-title">Merge <strong>${escapeHtml(name)}</strong> into:</div>
            <select class="tax-merge-select" data-merge-scope-target="${escapeAttr(name)}">${opts}</select>
          </div>
          <div class="pm-manage-btns">
            <button type="button" class="action-btn primary" data-confirm-merge-scope="${escapeAttr(name)}">Merge</button>
            <button type="button" class="action-btn" data-cancel-scope="1">Cancel</button>
          </div>
        </div>
      `;
    }

    return `
      <div class="pm-manage-row" data-scope-row="${escapeAttr(name)}">
        <div class="pm-manage-info">
          <div class="pm-manage-title">
            <span>${escapeHtml(name)}</span>
            <span class="pm-badge">${memCount} ${memCount === 1 ? 'memory' : 'memories'}</span>
          </div>
          <div class="pm-manage-sub">${escapeHtml(desc || 'No description')}</div>
        </div>
        <div class="pm-manage-btns">
          <button type="button" class="action-btn" data-edit-scope="${escapeAttr(name)}">Edit</button>
          ${targets.length ? `<button type="button" class="action-btn" data-merge-scope="${escapeAttr(name)}">Merge</button>` : ''}
          <button type="button" class="action-btn${isConfirmDel ? ' is-danger' : ''}" data-del-scope="${escapeAttr(name)}">${isConfirmDel ? 'Confirm delete' : 'Delete'}</button>
        </div>
      </div>
    `;
  }).join('');

  el.taxScopesList.querySelectorAll('[data-edit-scope]').forEach((btn) => {
    btn.addEventListener('click', () => {
      clearPendingRowStates();
      _editingScope = btn.dataset.editScope;
      renderScopesList();
    });
  });
  el.taxScopesList.querySelectorAll('[data-save-scope]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Update scope failed', () => {
      const name = btn.dataset.saveScope;
      const input = el.taxScopesList.querySelector(`[data-edit-scope-input="${CSS.escape(name)}"]`);
      return runScopeMutation({ action: 'update', name, description: input?.value?.trim() || '' }, `Updated scope '${name}'`);
    }));
  });
  el.taxScopesList.querySelectorAll('[data-merge-scope]').forEach((btn) => {
    btn.addEventListener('click', () => {
      clearPendingRowStates();
      _mergingScope = btn.dataset.mergeScope;
      renderScopesList();
    });
  });
  el.taxScopesList.querySelectorAll('[data-confirm-merge-scope]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Merge scope failed', () => {
      const name = btn.dataset.confirmMergeScope;
      const sel = el.taxScopesList.querySelector(`[data-merge-scope-target="${CSS.escape(name)}"]`);
      const targetName = sel?.value || '';
      if (!targetName) return undefined;
      return runScopeMutation({ action: 'merge', name, target_name: targetName }, `Merged '${name}' into '${targetName}'`);
    }));
  });
  el.taxScopesList.querySelectorAll('[data-del-scope]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Delete scope failed', () => {
      const name = btn.dataset.delScope;
      if (_confirmDeleteScope !== name) {
        clearPendingRowStates();
        _confirmDeleteScope = name;
        renderScopesList();
        return undefined;
      }
      return runScopeMutation({ action: 'delete', name }, `Deleted scope '${name}'`);
    }));
  });
  el.taxScopesList.querySelectorAll('[data-cancel-scope]').forEach((btn) => {
    btn.addEventListener('click', () => {
      clearPendingRowStates();
      renderScopesList();
    });
  });
}

function renderTagsList() {
  if (!el.taxTagsList) return;
  const tags = _taxData.tags || [];
  if (el.taxTagForm) el.taxTagForm.classList.toggle('hidden', !_taxData.supported);
  if (!_taxData.supported) {
    el.taxTagsList.innerHTML = `<div class="reader-empty"><p>${escapeHtml(_taxData.error || 'Server does not support taxonomy management yet.')}</p></div>`;
    return;
  }
  if (!tags.length) {
    el.taxTagsList.innerHTML = '<div class="reader-empty"><p>No tags registered yet.</p></div>';
    return;
  }

  el.taxTagsList.innerHTML = tags.map((t) => {
    const tag = String(t.tag || '');
    const desc = String(t.description || '');
    const memCount = Number(t.memory_count || 0);
    const assetCount = Number(t.asset_count || 0);
    const totalCount = Number(t.total_count ?? (memCount + assetCount));
    const isEditing = _editingTag === tag;
    const isMerging = _mergingTag === tag;
    const isConfirmDel = _confirmDeleteTag === tag;
    const targets = tags.filter((o) => String(o.tag) !== tag);

    if (isEditing) {
      return `
        <div class="pm-manage-row" data-tag-row="${escapeAttr(tag)}">
          <div class="pm-manage-info">
            <div class="pm-manage-title">#${escapeHtml(tag)}</div>
            <input class="pm-input tax-desc-input" data-edit-tag-input="${escapeAttr(tag)}" value="${escapeAttr(desc)}" placeholder="Tag description" maxlength="200" />
          </div>
          <div class="pm-manage-btns">
            <button type="button" class="action-btn primary" data-save-tag="${escapeAttr(tag)}">Save</button>
            <button type="button" class="action-btn" data-cancel-tag="1">Cancel</button>
          </div>
        </div>
      `;
    }

    if (isMerging) {
      const opts = targets.map((o) => `<option value="${escapeAttr(o.tag)}">#${escapeHtml(o.tag)}</option>`).join('');
      return `
        <div class="pm-manage-row" data-tag-row="${escapeAttr(tag)}">
          <div class="pm-manage-info">
            <div class="pm-manage-title">Merge <strong>#${escapeHtml(tag)}</strong> into:</div>
            <select class="tax-merge-select" data-merge-tag-target="${escapeAttr(tag)}">${opts}</select>
          </div>
          <div class="pm-manage-btns">
            <button type="button" class="action-btn primary" data-confirm-merge-tag="${escapeAttr(tag)}">Merge</button>
            <button type="button" class="action-btn" data-cancel-tag="1">Cancel</button>
          </div>
        </div>
      `;
    }

    return `
      <div class="pm-manage-row" data-tag-row="${escapeAttr(tag)}">
        <div class="pm-manage-info">
          <div class="pm-manage-title">
            <span>#${escapeHtml(tag)}</span>
            <span class="pm-badge">${totalCount} (${memCount}m · ${assetCount}a)</span>
          </div>
          <div class="pm-manage-sub">${escapeHtml(desc || 'No description')}</div>
        </div>
        <div class="pm-manage-btns">
          <button type="button" class="action-btn" data-edit-tag="${escapeAttr(tag)}">Edit</button>
          ${targets.length ? `<button type="button" class="action-btn" data-merge-tag="${escapeAttr(tag)}">Merge</button>` : ''}
          <button type="button" class="action-btn${isConfirmDel ? ' is-danger' : ''}" data-del-tag="${escapeAttr(tag)}">${isConfirmDel ? 'Confirm delete' : 'Delete'}</button>
        </div>
      </div>
    `;
  }).join('');

  el.taxTagsList.querySelectorAll('[data-edit-tag]').forEach((btn) => {
    btn.addEventListener('click', () => {
      clearPendingRowStates();
      _editingTag = btn.dataset.editTag;
      renderTagsList();
    });
  });
  el.taxTagsList.querySelectorAll('[data-save-tag]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Update tag failed', () => {
      const tag = btn.dataset.saveTag;
      const input = el.taxTagsList.querySelector(`[data-edit-tag-input="${CSS.escape(tag)}"]`);
      return runTagMutation({ action: 'update', tag, description: input?.value?.trim() || '' }, `Updated tag '#${tag}'`);
    }));
  });
  el.taxTagsList.querySelectorAll('[data-merge-tag]').forEach((btn) => {
    btn.addEventListener('click', () => {
      clearPendingRowStates();
      _mergingTag = btn.dataset.mergeTag;
      renderTagsList();
    });
  });
  el.taxTagsList.querySelectorAll('[data-confirm-merge-tag]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Merge tag failed', () => {
      const tag = btn.dataset.confirmMergeTag;
      const sel = el.taxTagsList.querySelector(`[data-merge-tag-target="${CSS.escape(tag)}"]`);
      const targetTag = sel?.value || '';
      if (!targetTag) return undefined;
      return runTagMutation({ action: 'merge', tag, target_tag: targetTag }, `Merged '#${tag}' into '#${targetTag}'`);
    }));
  });
  el.taxTagsList.querySelectorAll('[data-del-tag]').forEach((btn) => {
    btn.addEventListener('click', () => runSafe('Delete tag failed', () => {
      const tag = btn.dataset.delTag;
      if (_confirmDeleteTag !== tag) {
        clearPendingRowStates();
        _confirmDeleteTag = tag;
        renderTagsList();
        return undefined;
      }
      return runTagMutation({ action: 'delete', tag }, `Deleted tag '#${tag}'`);
    }));
  });
  el.taxTagsList.querySelectorAll('[data-cancel-tag]').forEach((btn) => {
    btn.addEventListener('click', () => {
      clearPendingRowStates();
      renderTagsList();
    });
  });
}

export async function loadTaxonomy() {
  if (!runtime.configured) {
    _taxData = { supported: false, scopes: [], tags: [], error: 'Connect a vault profile first.' };
    renderScopesList();
    renderTagsList();
    return;
  }
  const res = await app.callServerTool({
    name: 'agent_vault_taxonomy_list',
    arguments: {},
  });
  if (res?.isError) {
    setTaxStatus(res?.content?.[0]?.text || 'Could not load taxonomy', true);
    return;
  }
  const payload = res?.structuredContent;
  if (payload) {
    _taxData = {
      supported: payload.supported !== false,
      scopes: Array.isArray(payload.scopes) ? payload.scopes : [],
      tags: Array.isArray(payload.tags) ? payload.tags : [],
      error: String(payload.error || ''),
    };
  }
  if (!_taxData.supported && _taxData.error) {
    setTaxStatus(_taxData.error, false);
  }
  renderScopesList();
  renderTagsList();
}

export function closeTaxonomyModal() {
  clearPendingRowStates();
  el.taxonomyModal?.classList.add('hidden');
}

export async function openTaxonomyModal(tab = 'scopes') {
  clearPendingRowStates();
  setTaxStatus('');
  switchTaxTab(tab);
  el.taxonomyModal?.classList.remove('hidden');
  await loadTaxonomy();
}

export function bindTaxonomyEvents() {
  if (_eventsBound) return;
  _eventsBound = true;

  el.btnTaxonomy?.addEventListener('click', () => runSafe('Taxonomy failed', () => openTaxonomyModal('scopes')));
  el.btnTaxonomyClose?.addEventListener('click', closeTaxonomyModal);
  el.taxonomyModal?.addEventListener('click', (e) => {
    if (e.target === el.taxonomyModal) closeTaxonomyModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && el.taxonomyModal && !el.taxonomyModal.classList.contains('hidden')) {
      closeTaxonomyModal();
    }
  });
  el.taxonomyModal?.querySelectorAll('[data-tax-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchTaxTab(btn.dataset.taxTab));
  });

  el.taxScopeForm?.addEventListener('submit', (e) => {
    e.preventDefault();
    const name = el.taxScopeName?.value?.trim() || '';
    const desc = el.taxScopeDesc?.value?.trim() || '';
    if (!name) return;
    runSafe('Create scope failed', async () => {
      const ok = await runScopeMutation({ action: 'create', name, description: desc }, `Created scope '${name}'`);
      if (ok && el.taxScopeName && el.taxScopeDesc) {
        el.taxScopeName.value = '';
        el.taxScopeDesc.value = '';
      }
    });
  });

  el.taxTagForm?.addEventListener('submit', (e) => {
    e.preventDefault();
    const tag = el.taxTagName?.value?.trim() || '';
    const desc = el.taxTagDesc?.value?.trim() || '';
    if (!tag) return;
    runSafe('Create tag failed', async () => {
      const ok = await runTagMutation({ action: 'create', tag, description: desc }, `Created tag '#${tag}'`);
      if (ok && el.taxTagName && el.taxTagDesc) {
        el.taxTagName.value = '';
        el.taxTagDesc.value = '';
      }
    });
  });
}
