import {
  app,
  el,
  renderUnconfiguredNotice,
  runSafe,
  runtime,
  showToast,
  state,
} from './state.js';
import { escapeAttr, escapeHtml, formatDate } from './utils.js';

const SCOPE_PALETTE = [
  '#00e5ff', '#3ddc84', '#f5c451', '#a78bfa',
  '#f472b6', '#38bdf8', '#fb923c', '#c084fc',
];

let _callbacks = {
  syncFilterVisibility: () => {},
  openMemory: async () => {},
};

export function configureConstellation(callbacks) {
  _callbacks = { ..._callbacks, ...callbacks };
}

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

export const constState = {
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
  layoutKey: '',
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

export function stopConstellationOrbit() {
  if (constState.rafId !== null) {
    cancelAnimationFrame(constState.rafId);
    constState.rafId = null;
  }
}

export function startConstellationOrbit() {
  if (constState.rafId !== null || !constState.autoRotate || document.hidden) return;
  const tick = () => {
    if (
      document.hidden
      || runtime.activeTab !== 'memory'
      || state.memory.viewMode !== 'constellation'
      || !constState.autoRotate
    ) {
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

export function handleVisibilityChange() {
  if (document.hidden) {
    stopConstellationOrbit();
  } else if (
    runtime.activeTab === 'memory'
    && state.memory.viewMode === 'constellation'
    && constState.autoRotate
  ) {
    startConstellationOrbit();
  }
}

function buildConstellationLayout(rawNodes, rawEdges) {
  const layoutKey = `${rawNodes.length}:${rawEdges.length}:${rawNodes[0]?.uid || ''}:${rawNodes[rawNodes.length - 1]?.uid || ''}`;
  if (layoutKey === constState.layoutKey && constState.nodes.length === rawNodes.length) {
    return;
  }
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
  for (let iter = 0; iter < 45; iter++) {
    const cool = 1 - iter / 50;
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
  constState.layoutKey = layoutKey;
}

export function drawConstellation() {
  const canvas = el.constellationCanvas;
  const stage = el.constellationStage;
  if (!canvas || !stage) return;
  const rect = stage.getBoundingClientRect();
  if (!rect.width || !rect.height) return;

  const dpr = Math.min(window.devicePixelRatio || 1, 2);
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
  ctx.globalAlpha = 0.28;
  ctx.beginPath();
  for (const s of constState.bgStars) {
    const p = project3D(s.x, s.y, s.z, rect.width / 2, rect.height / 2, bgCosY, bgSinY, bgCosP, bgSinP);
    if (p.rz < -450 || p.sx < -10 || p.sy < -10 || p.sx > rect.width + 10 || p.sy > rect.height + 10) continue;
    ctx.moveTo(p.sx + s.size, p.sy);
    ctx.arc(p.sx, p.sy, s.size, 0, Math.PI * 2);
  }
  ctx.fill();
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

  const edgeBuckets = [[], [], []];
  const hitEdges = [];
  for (const e of constState.edges) {
    const pa = projMap.get(e.source);
    const pb = projMap.get(e.target);
    if (!pa || !pb) continue;
    const isHit = focusUid && (e.source === focusUid || e.target === focusUid);
    if (isHit) {
      hitEdges.push(pa.sx, pa.sy, pb.sx, pb.sy);
      continue;
    }
    const scopeMatch = !constState.highlightScope || pa.node.scope === constState.highlightScope || pb.node.scope === constState.highlightScope;
    if (focusUid || !scopeMatch) {
      edgeBuckets[0].push(pa.sx, pa.sy, pb.sx, pb.sy);
    } else {
      const avgDepth = (pa.depthFade + pb.depthFade) * 0.5;
      const bIdx = avgDepth < 0.55 ? 0 : (avgDepth < 0.8 ? 1 : 2);
      edgeBuckets[bIdx].push(pa.sx, pa.sy, pb.sx, pb.sy);
    }
  }
  const bucketStyles = [
    [focusUid || constState.highlightScope ? 'rgba(148, 178, 225, 0.03)' : 'rgba(148, 178, 225, 0.07)', 0.6],
    ['rgba(148, 178, 225, 0.12)', 0.75],
    ['rgba(148, 178, 225, 0.19)', 0.85],
  ];
  for (let b = 0; b < 3; b++) {
    const segs = edgeBuckets[b];
    if (!segs.length) continue;
    ctx.strokeStyle = bucketStyles[b][0];
    ctx.lineWidth = bucketStyles[b][1];
    ctx.beginPath();
    for (let i = 0; i < segs.length; i += 4) {
      ctx.moveTo(segs[i], segs[i + 1]);
      ctx.lineTo(segs[i + 2], segs[i + 3]);
    }
    ctx.stroke();
  }
  if (hitEdges.length) {
    ctx.strokeStyle = 'rgba(0, 229, 255, 0.9)';
    ctx.lineWidth = 1.85;
    ctx.beginPath();
    for (let i = 0; i < hitEdges.length; i += 4) {
      ctx.moveTo(hitEdges[i], hitEdges[i + 1]);
      ctx.lineTo(hitEdges[i + 2], hitEdges[i + 3]);
    }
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
      <span class="pill" style="border-color:${escapeAttr(scopeColor(node.scope))};color:${escapeAttr(scopeColor(node.scope))}">${escapeHtml(node.scope)} · ${escapeHtml(formatDate(node.ts))}</span>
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
          return `<button class="const-neighbor-btn" data-jump-uid="${escapeAttr(target.uid)}" type="button"><span>${escapeHtml(target.title)}</span><span class="related-sim">${Math.round(nb.similarity * 100)}%</span></button>`;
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
  document.getElementById('btn-const-open-mem')?.addEventListener('click', () => runSafe('Open memory failed', () => _callbacks.openMemory(node.uid)));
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
    if (runtime.activeTab !== 'memory' || state.memory.viewMode !== 'constellation') return;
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
      el.constellationTooltip.innerHTML = `<strong>${escapeHtml(hit.title)}</strong><br><span style="color:#a2aec4">${escapeHtml(hit.scope)} · ${escapeHtml(formatDate(hit.ts))} · ${hit.deg} links</span>`;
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
    if (runtime.activeTab === 'memory' && state.memory.viewMode === 'constellation') drawConstellation();
  });
  document.addEventListener('visibilitychange', handleVisibilityChange);
}

export async function openConstellation() {
  if (!runtime.configured) {
    renderUnconfiguredNotice(runtime.configError);
    return;
  }
  state.memory.viewMode = 'constellation';
  _callbacks.syncFilterVisibility();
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
      btn.innerHTML = `<span class="legend-dot" style="background:${escapeAttr(scopeColor(sc.scope))}"></span><span>${escapeHtml(sc.scope)} (${sc.count})</span>`;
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
    showToast(`Error loading constellation: ${err?.message || err}`);
  }
}
