export const KIND_META = {
  image: { icon: '🖼️', label: 'Image' },
  video: { icon: '🎬', label: 'Video' },
  audio: { icon: '🎵', label: 'Audio' },
  document: { icon: '📄', label: 'Document' },
  code: { icon: '💻', label: 'Code' },
  archive: { icon: '📦', label: 'Archive' },
  other: { icon: '📁', label: 'Other' },
};

export const KIND_ORDER = ['image', 'video', 'audio', 'document', 'code', 'archive', 'other'];

export const PAGE_SIZE = 50;

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function escapeAttr(str) {
  return escapeHtml(str);
}

/**
 * Validate media URLs before interpolating into `src`, `poster`, or `href` attributes.
 * Allows only base64 raster/audio data URIs and loopback HTTP(S) URLs.
 */
export function safeMediaSrc(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return '';
  if (/^data:(image\/(png|jpeg|jpg|webp|gif|bmp|tiff|avif|x-icon)|audio\/(mpeg|mp3|wav|x-wav|flac|ogg|opus|mp4|aac));base64,[A-Za-z0-9+/=\s]+$/i.test(s)) {
    return s;
  }
  try {
    const parsed = new URL(s);
    if (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:')
      && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
    ) {
      return parsed.href;
    }
  } catch {
    return '';
  }
  return '';
}

export function formatDate(iso) {
  if (!iso) return '';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso).slice(0, 10);
    return d.toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' });
  } catch {
    return String(iso).slice(0, 10);
  }
}

export function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n < 0) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

export function kindIcon(kind) {
  return (KIND_META[kind] || KIND_META.other).icon;
}

export function kindLabel(kind) {
  return (KIND_META[kind] || KIND_META.other).label;
}

export function extFromPath(relPath) {
  const name = String(relPath || '').split('/').pop() || '';
  const idx = name.lastIndexOf('.');
  if (idx > 0 && idx < name.length - 1) return name.slice(idx).toUpperCase().slice(0, 8);
  return '';
}

export function roleBadgeHtml(role) {
  const clean = String(role || 'attachment').toLowerCase();
  const safeCls = ['origin', 'attachment', 'reference'].includes(clean) ? clean : 'attachment';
  return `<span class="role-badge role-${safeCls}">${escapeHtml(clean)}</span>`;
}

export function kindBadgeHtml(kind) {
  const clean = String(kind || 'other').toLowerCase();
  const meta = KIND_META[clean] || KIND_META.other;
  return `<span class="kind-badge kind-${escapeAttr(clean)}">${meta.icon} ${escapeHtml(clean)}</span>`;
}

export function renderMarkdown(md) {
  const src = String(md || '').replace(/\r\n/g, '\n');
  const lines = src.split('\n');
  let html = '';
  let inCode = false;
  let codeBuf = [];
  let inList = false;
  let paraBuf = [];

  const flushPara = () => {
    if (!paraBuf.length) return;
    html += `<p>${paraBuf.map((line) => inlineMd(line)).join('<br>')}</p>`;
    paraBuf = [];
  };
  const flushList = () => {
    if (!inList) return;
    html += '</ul>';
    inList = false;
  };
  function inlineMd(text) {
    let s = escapeHtml(text);
    const codeSpans = [];
    s = s.replace(/`([^`]+)`/g, (_m, code) => {
      const idx = codeSpans.push(`<code>${code}</code>`) - 1;
      return `\u0000CODE${idx}\u0000`;
    });
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/\*([^*]+)\*/g, '<em>$1</em>');
    s = s.replace(/(?<![A-Za-z0-9_])_([^_]+)_(?![A-Za-z0-9_])/g, '<em>$1</em>');
    s = s.replace(/\u0000CODE(\d+)\u0000/g, (_m, idx) => codeSpans[Number(idx)] || '');
    return s;
  }

  for (const line of lines) {
    if (line.trim().startsWith('```')) {
      flushPara();
      flushList();
      if (!inCode) {
        inCode = true;
        codeBuf = [];
      } else {
        html += `<pre><code>${escapeHtml(codeBuf.join('\n'))}</code></pre>`;
        inCode = false;
      }
      continue;
    }
    if (inCode) {
      codeBuf.push(line);
      continue;
    }
    const trimmed = line.trim();
    if (!trimmed) {
      flushPara();
      flushList();
      continue;
    }
    if (/^---+$/.test(trimmed)) {
      flushPara();
      flushList();
      html += '<hr />';
      continue;
    }
    const hMatch = trimmed.match(/^(#{1,3})\s+(.+)$/);
    if (hMatch) {
      flushPara();
      flushList();
      html += `<h${hMatch[1].length}>${inlineMd(hMatch[2])}</h${hMatch[1].length}>`;
      continue;
    }
    if (trimmed.startsWith('>')) {
      flushPara();
      flushList();
      html += `<blockquote>${inlineMd(trimmed.replace(/^>\s?/, ''))}</blockquote>`;
      continue;
    }
    const liMatch = trimmed.match(/^[-*•]\s+(.+)$/);
    if (liMatch) {
      flushPara();
      if (!inList) {
        html += '<ul>';
        inList = true;
      }
      html += `<li>${inlineMd(liMatch[1])}</li>`;
      continue;
    }
    flushList();
    paraBuf.push(line);
  }
  flushPara();
  flushList();
  if (inCode) html += `<pre><code>${escapeHtml(codeBuf.join('\n'))}</code></pre>`;
  return html;
}

export function renderMatchBadge(item, hasQuery) {
  if (!hasQuery) return '';
  const matched = Array.isArray(item.matched_by) ? item.matched_by : [];
  const hasVec = matched.includes('vector');
  const hasLex = matched.includes('lexical');
  const pct = typeof item.vector_similarity === 'number' && item.vector_similarity > 0
    ? ` · ${Math.round(item.vector_similarity * 100)}%`
    : '';
  if (hasVec && hasLex) return `<span class="match-badge match-hybrid">⚡ Hybrid${escapeHtml(pct)}</span>`;
  if (hasVec) return `<span class="match-badge match-semantic">✨ Semantic${escapeHtml(pct)}</span>`;
  if (hasLex) return '<span class="match-badge match-lexical">🔎 Exact</span>';
  return '';
}

/**
 * Bounded LRU Map wrapper to cap client-side memory usage.
 */
export class BoundedMap {
  constructor(maxSize = 100) {
    this.maxSize = Math.max(1, Number(maxSize) || 1);
    this._map = new Map();
  }

  get size() {
    return this._map.size;
  }

  has(key) {
    return this._map.has(key);
  }

  get(key) {
    if (!this._map.has(key)) return undefined;
    const val = this._map.get(key);
    this._map.delete(key);
    this._map.set(key, val);
    return val;
  }

  set(key, val) {
    if (this._map.has(key)) {
      this._map.delete(key);
    }
    this._map.set(key, val);
    while (this._map.size > this.maxSize) {
      const oldestKey = this._map.keys().next().value;
      this._map.delete(oldestKey);
    }
    return this;
  }

  clear() {
    this._map.clear();
  }
}
