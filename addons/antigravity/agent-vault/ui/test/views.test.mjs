import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

// Reuse minimal DOM stub so view modules load cleanly in Node ESM.
const elements = new Map();
function makeEl(id = '') {
  const classes = new Set();
  const children = [];
  return {
    id,
    value: '',
    textContent: '',
    innerHTML: '',
    disabled: false,
    dataset: {},
    style: {},
    children,
    classList: {
      add: (...c) => c.forEach((x) => classes.add(x)),
      remove: (...c) => c.forEach((x) => classes.delete(x)),
      toggle: (c, force) => {
        const next = force === undefined ? !classes.has(c) : Boolean(force);
        if (next) classes.add(c);
        else classes.delete(c);
        return next;
      },
      contains: (c) => classes.has(c),
    },
    addEventListener: () => {},
    appendChild: (c) => children.push(c),
    querySelector: () => null,
    querySelectorAll: () => [],
    setAttribute: () => {},
    removeAttribute: () => {},
    focus: () => {},
    select: () => {},
    remove: () => {},
  };
}

if (!globalThis.document) {
  globalThis.document = {
    getElementById: (id) => {
      if (!elements.has(id)) elements.set(id, makeEl(id));
      return elements.get(id);
    },
    querySelectorAll: () => [],
    createElement: (tag) => makeEl(tag),
    body: { appendChild: () => {} },
    hidden: false,
  };
}
if (!globalThis.window) {
  globalThis.window = { open: () => {}, addEventListener: () => {} };
}

const stateMod = await import('../src/state.js');
const profilesMod = await import('../src/profilesView.js');
const taxonomyMod = await import('../src/taxonomyView.js');
const memoryMod = await import('../src/memoryView.js');
const assetsMod = await import('../src/assetsView.js');

describe('view modules (Node ESM smoke & pure state rendering)', () => {
  it('profilesView tracks active profile and renders escaped dropdown button', () => {
    profilesMod.setProfilesState({
      active_profile_id: 'p1',
      profiles: [
        { id: 'p1', label: 'Work <Vault>', url: 'https://a.example', auth_type: 'device', active: true },
        { id: 'p2', label: 'Personal', url: 'https://b.example', auth_type: 'token', active: false },
      ],
    });
    assert.equal(profilesMod.getActiveProfile()?.id, 'p1');
    profilesMod.renderProfileMenuButton();
    assert.match(stateMod.el.btnProfileMenu.innerHTML, /Work &lt;Vault&gt;/);
    assert.doesNotMatch(stateMod.el.btnProfileMenu.innerHTML, /<Vault>/);

    profilesMod.renderProfileDropdown();
    assert.match(stateMod.el.profileDropdown.innerHTML, /Work &lt;Vault&gt;/);
    assert.doesNotMatch(stateMod.el.profileDropdown.innerHTML, /<Vault>/);
    profilesMod.closeProfileModal();
    profilesMod.stopDevicePolling();
  });

  it('memoryView renders empty state when list is empty', () => {
    stateMod.state.memory.items = [];
    stateMod.state.memory.total = 0;
    memoryMod.renderMemoryList();
    assert.match(stateMod.el.itemsList.innerHTML, /No matching memories/i);
  });

  it('assetsView renders empty state and kind ribbon safely', () => {
    stateMod.runtime.activeTab = 'assets';
    stateMod.runtime.overview = { assets: { total: 4, kinds: { image: 3, code: 1 } } };
    stateMod.state.assets.items = [];
    stateMod.state.assets.totalAvailable = 0;
    assetsMod.renderAssetKindRibbon();
    assert.equal(stateMod.el.assetKindRibbon.classList.contains('hidden'), false);
    assetsMod.renderAssetGrid();
    assert.match(stateMod.el.galleryGrid.innerHTML, /No assets found/i);
    assert.equal(stateMod.el.galleryMeta.textContent, '0 assets');
  });

  it('taxonomyView exposes modal open/close/bind helpers cleanly', () => {
    assert.equal(typeof taxonomyMod.loadTaxonomy, 'function');
    assert.equal(typeof taxonomyMod.openTaxonomyModal, 'function');
    assert.equal(typeof taxonomyMod.bindTaxonomyEvents, 'function');
    taxonomyMod.closeTaxonomyModal();
    assert.equal(stateMod.el.taxonomyModal.classList.contains('hidden'), true);
  });
});
