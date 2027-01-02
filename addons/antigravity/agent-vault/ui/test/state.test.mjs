import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';

// Install minimal DOM stub before importing state.js (which queries DOM ids at module load).
const elements = new Map();
function makeEl(id = '') {
  const classes = new Set();
  const listeners = new Map();
  return {
    id,
    value: '',
    textContent: '',
    innerHTML: '',
    disabled: false,
    dataset: {},
    style: {},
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
    addEventListener: (ev, fn) => {
      const list = listeners.get(ev) || [];
      list.push(fn);
      listeners.set(ev, list);
    },
    dispatch: (ev) => {
      (listeners.get(ev) || []).forEach((fn) => fn());
    },
    querySelector: () => makeEl('child'),
    setAttribute: () => {},
    focus: () => {},
    select: () => {},
    remove: () => {},
  };
}

globalThis.document = {
  getElementById: (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  },
  querySelectorAll: () => [],
  createElement: (tag) => makeEl(tag),
  body: { appendChild: () => {} },
};
globalThis.window = {
  open: () => {},
  addEventListener: () => {},
};

const stateMod = await import('../src/state.js');
const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

describe('state.js', () => {
  it('syncs APP_VERSION with ui/package.json', () => {
    assert.equal(stateMod.APP_VERSION, pkg.version);
  });

  it('bounds and clears thumb/full/text caches', () => {
    stateMod.thumbCache.set('k1', 'v1');
    stateMod.fullMediaCache.set('m1', 'v2');
    stateMod.textPreviewCache.set('t1', 'v3');
    assert.equal(stateMod.thumbCache.size, 1);
    assert.equal(stateMod.fullMediaCache.size, 1);
    assert.equal(stateMod.textPreviewCache.size, 1);

    stateMod.clearCaches();
    assert.equal(stateMod.thumbCache.size, 0);
    assert.equal(stateMod.fullMediaCache.size, 0);
    assert.equal(stateMod.textPreviewCache.size, 0);
  });

  it('updates header count badges from runtime.overview', () => {
    stateMod.runtime.overview = { memory: { total: 42 }, assets: { total: 17 } };
    stateMod.updateBadges();
    assert.equal(stateMod.el.badgeMemory.textContent, '42');
    assert.equal(stateMod.el.badgeAssets.textContent, '17');
  });

  it('wires default connect handler in renderUnconfiguredNotice', () => {
    let clicked = 0;
    const fakeBtn = makeEl('cta');
    stateMod.el.readerContent.querySelector = (sel) => (sel === '[data-open-connect]' ? fakeBtn : null);
    stateMod.el.galleryGrid.querySelector = () => null;
    stateMod.setDefaultConnectHandler(() => {
      clicked += 1;
    });
    stateMod.renderUnconfiguredNotice('Please connect');
    assert.match(stateMod.el.readerContent.innerHTML, /Connect a Vault/);
    fakeBtn.dispatch('click');
    assert.equal(clicked, 1);
    stateMod.setDefaultConnectHandler(null);
  });
});
