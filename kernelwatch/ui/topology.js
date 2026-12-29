// Hand-rolled 3D projection of workloads, processes and connections.
const TAU = Math.PI * 2;
const C = { amber: [232, 176, 75], fg: [236, 228, 212], sage: [156, 194, 174], clay: [217, 165, 140], crit: [255, 107, 94], critical: [255, 107, 94], high: [255, 154, 85], medium: [232, 201, 90], low: [159, 182, 196] };
const rgba = (c, a = 1) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;
const ease = (t) => 1 - Math.pow(1 - Math.min(1, Math.max(0, t)), 3);
const MAX_NODES = 14, MAX_ENDS = 10, MAX_PROCS = 9;
const HOME = { yaw: -0.5, pitch: 0.46, zoom: 1 };
const FONT = '11px ui-monospace, "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", monospace';

export class Topology {
  constructor(canvas, { onHover, onPick, still }) {
    Object.assign(this, { canvas, onHover, onPick, still });
    this.ctx = canvas.getContext('2d');
    this.nodes = new Map(); this.ends = new Map(); this.links = new Map();
    this.cam = { ...HOME }; this.goal = { ...HOME };
    this.scroll = 0; this.focus = ''; this.hover = null; this.hits = []; this.dirty = true; this.visible = true;
    this.resize();
    new ResizeObserver(() => this.resize()).observe(canvas);
    new IntersectionObserver(([e]) => { this.visible = e.isIntersecting; }).observe(canvas);
    this.bind();
    const loop = (t) => { if (this.visible && (!this.still || this.dirty)) this.draw(t / 1000); requestAnimationFrame(loop); };
    requestAnimationFrame(loop);
  }

  resize() {
    const r = this.canvas.getBoundingClientRect(), d = Math.min(devicePixelRatio || 1, 2);
    this.w = r.width; this.h = r.height;
    this.canvas.width = r.width * d; this.canvas.height = r.height * d;
    this.ctx.setTransform(d, 0, 0, d, 0, 0); this.dirty = true;
  }

  bind() {
    const c = this.canvas; let drag = null;
    const at = (e) => { const r = c.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    c.addEventListener('pointerdown', (e) => { drag = { p: at(e), yaw: this.goal.yaw, pitch: this.goal.pitch, moved: false }; c.setPointerCapture(e.pointerId); });
    c.addEventListener('pointermove', (e) => {
      const [x, y] = at(e);
      if (drag) {
        const dx = x - drag.p[0], dy = y - drag.p[1];
        if (Math.abs(dx) + Math.abs(dy) > 4) { drag.moved = true; c.classList.add('drag'); }
        if (drag.moved) { this.goal.yaw = drag.yaw + dx * 0.008; this.goal.pitch = Math.min(1.35, Math.max(0.15, drag.pitch + dy * 0.006)); this.dirty = true; this.setHover(null); }
        return;
      }
      this.setHover(this.pick(x, y), x, y);
    });
    c.addEventListener('pointerup', (e) => {
      if (drag && !drag.moved) { const h = this.pick(...at(e)); this.onPick(h ? h.key : ''); }
      drag = null; c.classList.remove('drag');
    });
    c.addEventListener('pointercancel', () => { drag = null; c.classList.remove('drag'); });
    c.addEventListener('pointerleave', () => this.setHover(null));
    c.addEventListener('wheel', (e) => { if (e.ctrlKey || e.metaKey) { e.preventDefault(); this.move(e.deltaY < 0 ? 'in' : 'out'); } }, { passive: false });
  }

  pick(x, y) {
    let best = null, d = 26;
    for (const h of this.hits) { const k = Math.hypot(h.x - x, h.y - y); if (k < d) { d = k; best = h.node; } }
    return best;
  }
  setHover(n, x, y) {
    if (n !== this.hover) { this.hover = n; this.dirty = true; this.canvas.classList.toggle('over', !!n); }
    this.onHover(n, x, y);
  }
  move(a) {
    const g = this.goal;
    if (a === 'left') g.yaw -= 0.5; if (a === 'right') g.yaw += 0.5;
    if (a === 'in') g.zoom = Math.min(2.2, g.zoom * 1.2); if (a === 'out') g.zoom = Math.max(0.6, g.zoom / 1.2);
    if (a === 'reset') Object.assign(g, HOME);
    this.dirty = true;
  }
  setFocus(k) { this.focus = k; this.dirty = true; }
  setScroll(s) { if (!this.still) this.scroll = s; }
  clear() { this.nodes.clear(); this.ends.clear(); this.links.clear(); this.dirty = true; }

  add(key, label, ns, e, sev, live) {
    const now = performance.now() / 1000;
    const born = this.still ? -10 : now + (live ? 0 : Math.min(this.nodes.size, 10) * 0.07);
    let n = this.nodes.get(key);
    if (!n) {
      if (this.nodes.size >= MAX_NODES) {
        const old = [...this.nodes.values()].filter((o) => !o.sev && o.key !== this.focus).sort((a, b) => a.seen - b.seen)[0];
        if (!old) return;
        this.nodes.delete(old.key);
        for (const [k, l] of this.links) if (l.from === old) this.links.delete(k);
        for (const [k, d] of this.ends) if (![...this.links.values()].some((l) => l.to === d)) this.ends.delete(k);
      }
      n = { key, label, ns, count: 0, hits: 0, sev: '', rank: -1, procs: new Map(), born, x: 0, z: 0, pulse: -10, placed: false };
      this.nodes.set(key, n); this.layout();
    }
    n.count++; n.seen = now; if (live) n.pulse = now;
    const comm = e.process.comm;
    let p = n.procs.get(comm);
    if (!p) {
      if (n.procs.size >= MAX_PROCS) { const o = [...n.procs.values()].find((q) => !q.sev); if (o) n.procs.delete(o.comm); }
      if (n.procs.size < MAX_PROCS) { p = { comm, n: 0, sev: '', born: live && !this.still ? now : born + 0.3 }; n.procs.set(comm, p); }
    }
    if (p) { p.n++; if (sev) p.sev = sev; }
    if (sev) this.mark(n, sev, live);
    if (e.type === 'connect') {
      const id = e.dst_ip.includes(':') ? `[${e.dst_ip}]:${e.dst_port}` : `${e.dst_ip}:${e.dst_port}`;
      let d = this.ends.get(id);
      if (!d) {
        if (this.ends.size >= MAX_ENDS && !sev) {
          const o = [...this.ends.values()].filter((q) => !q.sev).sort((a, b) => a.seen - b.seen)[0];
          if (!o) return;
          this.ends.delete(o.id); for (const [k, l] of this.links) if (l.to === o) this.links.delete(k);
        }
        d = { id, sev: '', seen: now, x: 0, z: 0, placed: false }; this.ends.set(id, d);
      }
      d.seen = now; if (sev) d.sev = sev;
      const lk = key + '>' + id; let l = this.links.get(lk);
      if (!l) { l = { from: n, to: d, n: 0, sev: '', born: live && !this.still ? now : born + 0.4, shot: -10 }; this.links.set(lk, l); this.layout(); }
      l.n++; if (sev) l.sev = sev; if (live) l.shot = now;
    }
    this.dirty = true;
  }

  mark(n, sev, live) {
    const r = ['low', 'medium', 'high', 'critical'].indexOf(sev);
    n.hits++; if (r >= n.rank) { n.rank = r; n.sev = sev; }
    if (live) n.alarm = performance.now() / 1000;
  }

  layout() {
    const ns = [...this.nodes.values()].sort((a, b) => (a.ns + a.label).localeCompare(b.ns + b.label));
    const R = ns.length === 1 ? 0 : 0.4 + Math.min(ns.length, 10) * 0.022;
    ns.forEach((n, i) => {
      n.a = (i / ns.length) * TAU;
      const r = ns.length > 10 && i % 2 ? R * 0.6 : R;
      n.tx = Math.cos(n.a) * r; n.tz = Math.sin(n.a) * r;
      if (!n.placed || this.still) { n.x = n.tx; n.z = n.tz; n.placed = true; }
    });
    const ends = [...this.ends.values()].map((d) => {
      let x = 0, z = 0;
      for (const l of this.links.values()) if (l.to === d) { x += l.from.tx; z += l.from.tz; }
      return { d, a: Math.atan2(z, x) };
    }).sort((p, q) => p.a - q.a);
    const gap = Math.min(0.6, TAU / Math.max(ends.length, 1));
    for (let it = 0; it < 20; it++) for (let i = 0; i < ends.length && ends.length > 1; i++) {
      const p = ends[i], q = ends[(i + 1) % ends.length];
      let diff = q.a - p.a; if (i === ends.length - 1) diff += TAU;
      if (diff < gap) { p.a -= (gap - diff) / 2; q.a += (gap - diff) / 2; }
    }
    for (const { d, a } of ends) {
      d.tx = Math.cos(a) * 1.0; d.tz = Math.sin(a) * 1.0;
      if (!d.placed || this.still) { d.x = d.tx; d.z = d.tz; d.placed = true; }
    }
  }

  proj(x, y, z) {
    const cy = Math.cos(this.yaw), sy = Math.sin(this.yaw), cp = Math.cos(this.pitch), sp = Math.sin(this.pitch);
    const X = x * cy - z * sy, Z = x * sy + z * cy;
    const Y = y * cp - Z * sp, D = y * sp + Z * cp;
    const k = (3.2 / (3.2 - D)) * this.scale;
    return [this.w / 2 + X * k, this.h * 0.5 - Y * k, k, D];
  }
  path(pts, close) { const g = this.ctx; g.beginPath(); pts.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1]))); if (close) g.closePath(); }
  ring(r, y, cx = 0, cz = 0, n = 72, rot = 0) { return Array.from({ length: n }, (_, i) => this.proj(cx + Math.cos(rot + (i / n) * TAU) * r, y, cz + Math.sin(rot + (i / n) * TAU) * r)); }

  draw(t) {
    this.dirty = false;
    const g = this.ctx, f = this.still ? 1 : 0.12;
    for (const k in HOME) this.cam[k] += (this.goal[k] - this.cam[k]) * f;
    const drift = this.still ? 0 : Math.sin(t * 0.12) * 0.35;
    this.yaw = this.cam.yaw + drift + this.scroll * 0.8;
    this.pitch = Math.min(1.4, this.cam.pitch + this.scroll * 0.5);
    this.scale = Math.min(this.w * (this.w < 600 ? 0.5 : 0.36), this.h * 0.57) * this.cam.zoom;
    for (const o of [...this.nodes.values(), ...this.ends.values()]) { o.x += (o.tx - o.x) * 0.1; o.z += (o.tz - o.z) * 0.1; if (this.still) { o.x = o.tx; o.z = o.tz; } }
    g.clearRect(0, 0, this.w, this.h); g.font = FONT; g.lineWidth = 1;

    // Kernel plate below, userspace plane above.
    const K = -0.3, E = 0.16;
    this.path(this.ring(0.82, K), true); g.fillStyle = rgba(C.amber, 0.035); g.fill(); g.strokeStyle = rgba(C.amber, 0.28); g.stroke();
    for (const r of [0.2, 0.4, 0.6]) { this.path(this.ring(r, K), true); g.strokeStyle = rgba(C.amber, 0.1); g.stroke(); }
    g.beginPath();
    for (let i = 0; i < 72; i++) {
      const a = (i / 72) * TAU, r2 = i % 6 ? 0.845 : 0.88;
      const p = this.proj(Math.cos(a) * 0.82, K, Math.sin(a) * 0.82), q = this.proj(Math.cos(a) * r2, K, Math.sin(a) * r2);
      g.moveTo(p[0], p[1]); g.lineTo(q[0], q[1]);
    }
    g.strokeStyle = rgba(C.amber, 0.3); g.stroke();
    if (!this.still) {
      const s = t * 0.5;
      for (let i = 0; i < 14; i++) {
        const a = s - i * 0.03;
        this.path([this.proj(0, K, 0), this.proj(Math.cos(a) * 0.82, K, Math.sin(a) * 0.82), this.proj(Math.cos(a - 0.03) * 0.82, K, Math.sin(a - 0.03) * 0.82)], true);
        g.fillStyle = rgba(C.amber, 0.07 * (1 - i / 14)); g.fill();
      }
    }
    g.setLineDash([2, 6]); this.path(this.ring(1.0, E), true); g.strokeStyle = rgba(C.clay, 0.3); g.stroke(); g.setLineDash([]);
    const lab = this.proj(Math.sin(this.yaw) * 0.9, K, Math.cos(this.yaw) * 0.9);
    g.textAlign = 'center'; g.fillStyle = rgba(C.amber, 0.6); if (this.w > 600) g.fillText('RING 0 · KERNEL', lab[0], lab[1] + 16);

    const active = this.hover ? this.hover.key : this.focus;
    const alpha = (n) => (!active || active === n.key ? 1 : 0.22);

    // Drop lines to the kernel.
    for (const n of this.nodes.values()) {
      const a = alpha(n) * ease((t - n.born) / 0.8), col = n.rank >= 2 ? C[n.sev] : C.amber;
      const top = this.proj(n.x, 0, n.z), bot = this.proj(n.x, K, n.z);
      this.path([top, bot]); g.strokeStyle = rgba(col, 0.3 * a); g.stroke();
      this.path(this.ring(0.035, K, n.x, n.z, 16), true); g.strokeStyle = rgba(col, 0.6 * a); g.stroke();
      const ph = (t - n.pulse) / 0.9;
      if (!this.still && ph < 1) { g.fillStyle = rgba(col, a); g.fillRect(bot[0] - 1.5, bot[1] + (top[1] - bot[1]) * ph - 1.5, 3, 3); }
    }

    // Connections.
    for (const l of this.links.values()) {
      const grow = ease((t - l.born) / 0.9); if (grow <= 0) continue;
      const a = alpha(l.from), col = l.sev ? C[l.sev] : C.clay;
      const pt = (u) => this.proj(l.from.x + (l.to.x - l.from.x) * u, 0.08 + Math.sin(u * Math.PI) * 0.2 + u * (E - 0.08), l.from.z + (l.to.z - l.from.z) * u);
      const pts = []; for (let i = 0; i <= 24; i++) pts.push(pt((i / 24) * grow));
      this.path(pts); g.lineWidth = l.sev ? 1.6 : 1; g.strokeStyle = rgba(col, (l.sev ? 0.9 : active ? 0.8 : 0.3) * a);
      if (!l.sev) { g.setLineDash([3, 4]); g.lineDashOffset = this.still ? 0 : -t * 8; }
      g.stroke(); g.setLineDash([]); g.lineWidth = 1;
      const ph = (t - l.shot) / 1.1;
      const u = this.still ? -1 : ph < 1 ? ph : l.sev ? (t * 0.45 + l.n * 0.37) % 1 : -1;
      if (u >= 0) { const p = pt(u); g.fillStyle = rgba(col, a); g.beginPath(); g.arc(p[0], p[1], 2.6, 0, TAU); g.fill(); }
    }

    const labels = [];
    const mid = this.w / 2;
    for (const d of this.ends.values()) {
      const ls = [...this.links.values()].filter((l) => l.to === d);
      const a = Math.max(0, ...ls.map((l) => alpha(l.from)));
      const p = this.proj(d.x, E, d.z), col = d.sev ? C[d.sev] : C.clay;
      g.fillStyle = '#0e0c0a'; g.strokeStyle = rgba(col, a);
      g.beginPath(); g.rect(p[0] - 3.5, p[1] - 3.5, 7, 7); g.fill(); g.stroke();
      if (active ? a === 1 : d.sev || (this.w > 700 && ls.some((l) => l.n > 6))) labels.push({ text: d.id, x: p[0], y: p[1], side: p[0] < mid ? -1 : 1, col: rgba(col, 0.9 * a), pri: d.sev ? 2 : 0 });
    }

    // Workloads, far to near.
    this.hits = [];
    const order = [...this.nodes.values()].map((n) => [n, this.proj(n.x, 0, n.z)]).sort((a, b) => a[1][3] - b[1][3]);
    for (const [n, base] of order) {
      const grow = ease((t - n.born) / 0.7); if (grow <= 0) continue;
      const a = alpha(n) * grow, col = n.rank >= 2 ? C[n.sev] : C.amber;
      const r = 0.075, h = (0.04 + Math.min(0.1, Math.log2(n.count + 1) * 0.014)) * grow;
      const lo = this.ring(r, 0, n.x, n.z, 6, 0.5), hi = this.ring(r, h, n.x, n.z, 6, 0.5);
      const faces = lo.map((_, i) => i).sort((i, j) => lo[i][3] + lo[(i + 1) % 6][3] - lo[j][3] - lo[(j + 1) % 6][3]);
      for (const i of faces) {
        const j = (i + 1) % 6;
        this.path([lo[i], lo[j], hi[j], hi[i]], true);
        g.fillStyle = `rgba(20,17,13,${a})`; g.fill(); g.fillStyle = rgba(col, (0.08 + (i % 3) * 0.07) * a); g.fill();
        g.strokeStyle = rgba(col, 0.55 * a); g.stroke();
      }
      this.path(hi, true); g.fillStyle = `rgba(24,20,15,${a})`; g.fill(); g.fillStyle = rgba(col, (active === n.key ? 0.5 : 0.25) * a); g.fill();
      g.strokeStyle = rgba(col, a); g.stroke();
      for (const [start, c2] of [[n.pulse, col], [n.alarm ?? -10, C.crit]]) {
        const ph = (t - start) / 1.4;
        if (!this.still && ph < 1) { this.path(this.ring(r + ph * 0.16, 0, n.x, n.z, 6, 0.5), true); g.strokeStyle = rgba(c2, (1 - ph) * 0.8 * a); g.stroke(); }
      }
      if (n.sev) { this.path(this.ring(r * 1.45, 0, n.x, n.z, 6, 0.5), true); g.strokeStyle = rgba(C[n.sev], 0.6 * a); g.stroke(); }
      let i = 0; const c0 = this.proj(n.x, h, n.z);
      for (const p of n.procs.values()) {
        const pg = ease((t - p.born) / 0.6), ang = i * 2.4, rad = i ? 0.018 + i * 0.005 : 0, idx = i++;
        const px = n.x + Math.cos(ang) * rad, pz = n.z + Math.sin(ang) * rad;
        const len = (0.07 + Math.min(0.16, Math.log2(p.n + 1) * 0.03) + (p.sev ? 0.05 : 0)) * pg;
        const b = this.proj(px, h, pz), e = this.proj(px, h + len, pz), pc = p.sev ? C[p.sev] : C.fg;
        this.path([b, e]); g.strokeStyle = rgba(pc, 0.6 * a); g.stroke();
        g.fillStyle = rgba(pc, a); g.fillRect(e[0] - 2, e[1] - 2, 4, 4);
        if (active === n.key) labels.push({ text: p.comm, x: c0[0] - 90, y: c0[1] - 40 - idx * 15, side: -1, col: rgba(pc, 0.95), pri: 4.5, from: e });
      }
      const c = this.proj(n.x, h / 2, n.z);
      this.hits.push({ x: c[0], y: c[1], node: n });
      if (!active || active === n.key) labels.push({ text: n.label.replace(/^(.{3,}?)-(?:[a-z0-9]*\d[a-z0-9]*|[a-z0-9]{8,10})-[a-z0-9]{5}$/, '$1'), x: base[0], y: base[1] + r * base[2] * 0.7 + 14, side: 0, col: rgba(n.sev ? C[n.sev] : C.fg, a), pri: active === n.key ? 5 : n.sev ? 4 : 3.5 });
    }

    // Place labels by priority, skipping collisions.
    const used = [];
    labels.sort((p, q) => q.pri - p.pri);
    for (const l of labels) {
      const text = l.text.length > 26 ? l.text.slice(0, 25) + '…' : l.text, w = g.measureText(text).width;
      let x = l.side === 0 ? l.x - w / 2 : l.side > 0 ? l.x + 9 : l.x - 9 - w;
      x = Math.max(6, Math.min(this.w - w - 6, x));
      let y = l.y + 4, ok = false;
      for (const dy of l.pri >= 3 ? [0, 14, -14, 28, -28] : [0]) {
        const yy = l.y + 4 + dy;
        if (!used.some((u) => x < u[0] + u[2] + 6 && x + w + 6 > u[0] && Math.abs(yy - u[1]) < 14)) { y = yy; ok = true; break; }
      }
      if (!ok) continue;
      used.push([x, y, w]);
      if (l.from) { this.path([[x + w + 4, y - 4], l.from]); g.strokeStyle = 'rgba(236,228,212,.18)'; g.stroke(); }
      g.textAlign = 'left'; g.lineWidth = 4; g.strokeStyle = 'rgba(14,12,10,.85)'; g.strokeText(text, x, y); g.lineWidth = 1;
      g.fillStyle = l.col; g.fillText(text, x, y);
    }
  }
}
