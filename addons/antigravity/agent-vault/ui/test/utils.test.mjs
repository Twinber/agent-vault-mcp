import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  BoundedMap,
  PAGE_SIZE,
  escapeAttr,
  escapeHtml,
  extFromPath,
  formatBytes,
  formatDate,
  kindBadgeHtml,
  renderMarkdown,
  renderMatchBadge,
  roleBadgeHtml,
  safeMediaSrc,
} from '../src/utils.js';

describe('XSS escaping helpers', () => {
  it('escapes HTML special characters including single quotes', () => {
    const raw = `<script>alert("xss" & '1')</script>`;
    assert.equal(
      escapeHtml(raw),
      '&lt;script&gt;alert(&quot;xss&quot; &amp; &#39;1&#39;)&lt;/script&gt;',
    );
    assert.equal(escapeAttr(raw), escapeHtml(raw));
  });

  it('prevents XSS when formatDate receives malformed non-ISO payloads', () => {
    const evil = `<img src=x onerror=alert(1)>`;
    const formatted = formatDate(evil);
    const rendered = escapeHtml(formatted);
    assert.equal(rendered.includes('<img'), false);
    assert.equal(rendered.includes('&lt;img'), true);
  });

  it('formats valid ISO dates cleanly', () => {
    const out = formatDate('2026-03-15T12:00:00Z');
    assert.ok(out.includes('2026'));
    assert.equal(formatDate(''), '');
  });

  it('escapes attributes in role and kind badges', () => {
    const role = roleBadgeHtml(`"><script>alert(1)</script>`);
    assert.equal(role.includes('<script>'), false);
    assert.ok(role.includes('role-attachment'));

    const kind = kindBadgeHtml(`"><img src=x>`);
    assert.equal(kind.includes('<img'), false);
    assert.ok(kind.includes('&lt;img'));
  });
});

describe('safeMediaSrc', () => {
  it('allows valid base64 raster/audio data URIs', () => {
    const png = 'data:image/png;base64,iVBORw0KGgo=';
    const mp3 = 'data:audio/mpeg;base64,//uQxAAA';
    assert.equal(safeMediaSrc(png), png);
    assert.equal(safeMediaSrc(mp3), mp3);
  });

  it('rejects svg data URIs and script schemes', () => {
    assert.equal(safeMediaSrc('data:image/svg+xml;base64,PHN2Zz4='), '');
    assert.equal(safeMediaSrc('javascript:alert(1)'), '');
    assert.equal(safeMediaSrc('vbscript:msgbox(1)'), '');
    assert.equal(safeMediaSrc('file:///etc/passwd'), '');
  });

  it('allows loopback http(s) URLs and rejects remote origins', () => {
    const ok = 'http://127.0.0.1:41234/media?path=x&exp=1&sig=abc';
    assert.equal(safeMediaSrc(ok), ok);
    assert.equal(safeMediaSrc('https://localhost:8443/media?sig=abc'), 'https://localhost:8443/media?sig=abc');
    assert.equal(safeMediaSrc('https://evil.example.com/payload.mp4'), '');
  });
});

describe('formatting & markdown helpers', () => {
  it('formats byte sizes cleanly', () => {
    assert.equal(formatBytes(512), '512 B');
    assert.equal(formatBytes(2048), '2.0 KiB');
    assert.equal(formatBytes(2 * 1024 * 1024), '2.00 MiB');
    assert.equal(formatBytes(-1), '');
  });

  it('extracts uppercase extensions', () => {
    assert.equal(extFromPath('dir/photo.webp'), '.WEBP');
    assert.equal(extFromPath('Makefile'), '');
  });

  it('escapes raw HTML inside markdown and preserves snake_case in inline code', () => {
    const html = renderMarkdown('# Hello <script>x</script>\n\nCall `agent_vault_open` now.\n\n- **bold** item\n\n```\n<b>raw</b>\n```');
    assert.equal(html.includes('<script>'), false);
    assert.ok(html.includes('&lt;script&gt;'));
    assert.ok(html.includes('<code>agent_vault_open</code>'));
    assert.ok(html.includes('<strong>bold</strong>'));
    assert.ok(html.includes('<pre><code>&lt;b&gt;raw&lt;/b&gt;</code></pre>'));
  });

  it('escapes match badge percentage cleanly', () => {
    assert.ok(renderMatchBadge({ matched_by: ['vector', 'lexical'], vector_similarity: 0.87 }, true).includes('87%'));
    assert.equal(renderMatchBadge({ matched_by: ['vector'] }, false), '');
  });

  it('exports default incremental PAGE_SIZE of 50', () => {
    assert.equal(PAGE_SIZE, 50);
  });
});

describe('BoundedMap LRU eviction', () => {
  it('evicts least-recently-used entries when exceeding maxSize', () => {
    const cache = new BoundedMap(2);
    cache.set('a', 1);
    cache.set('b', 2);
    assert.equal(cache.get('a'), 1); // refreshes 'a'
    cache.set('c', 3); // should evict 'b'
    assert.equal(cache.has('b'), false);
    assert.equal(cache.get('a'), 1);
    assert.equal(cache.get('c'), 3);
    assert.equal(cache.size, 2);
    cache.clear();
    assert.equal(cache.size, 0);
  });
});
