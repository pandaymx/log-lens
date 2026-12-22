import type {
  LatencyHistogramBucket,
  LatencyStats,
  StatusDistribution,
  TimelineBucket,
  WaterfallRow,
} from '../core/types.ts';
import { SOURCE_META } from '../core/types.ts';

function esc(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function fmtMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return '—';
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)}s`;
  if (ms >= 100) return `${Math.round(ms)}ms`;
  return `${Math.round(ms * 10) / 10}ms`;
}

function fmtClock(ms: number): string {
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export interface TooltipController {
  show(evt: MouseEvent, html: string): void;
  hide(): void;
}

export function renderTimelineSvg(
  container: HTMLElement,
  buckets: TimelineBucket[],
  tooltip: TooltipController,
  onSelectBucket?: (b: TimelineBucket) => void,
): void {
  if (buckets.length === 0) {
    container.innerHTML = '<div class="empty-state">当前日志未提取到时间戳，无法绘制时间轴。</div>';
    return;
  }

  const width = Math.max(600, container.clientWidth || 720);
  const height = 210;
  const padL = 44;
  const padR = 52;
  const padT = 16;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const maxCount = Math.max(1, ...buckets.map((b) => b.total));
  const maxLat = Math.max(100, ...buckets.map((b) => Math.max(b.p99 ?? 0, b.p95 ?? 0)));
  const bw = plotW / buckets.length;

  const yCount = (v: number) => padT + plotH - (v / maxCount) * plotH;
  const yLat = (v: number) => padT + plotH - (v / maxLat) * plotH;

  let grid = '';
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH * i) / 4;
    const cVal = Math.round(maxCount * (1 - i / 4));
    const lVal = maxLat * (1 - i / 4);
    grid += `<line x1="${padL}" y1="${y}" x2="${padL + plotW}" y2="${y}" stroke="var(--border)" stroke-dasharray="3,3" stroke-width="1"/>`;
    grid += `<text x="${padL - 6}" y="${y + 3}" text-anchor="end" font-size="10" fill="var(--text-dim)" class="mono">${cVal}</text>`;
    grid += `<text x="${padL + plotW + 6}" y="${y + 3}" text-anchor="start" font-size="10" fill="var(--text-dim)" class="mono">${fmtMs(lVal)}</text>`;
  }

  let bars = '';
  const p95Pts: string[] = [];
  const p99Pts: string[] = [];
  let xLabels = '';
  const labelEvery = Math.max(1, Math.floor(buckets.length / 7));

  buckets.forEach((b, i) => {
    const x = padL + i * bw;
    const w = Math.max(2, bw - 2);
    const totalH = (b.total / maxCount) * plotH;
    const errH = (b.errors / maxCount) * plotH;
    const okH = Math.max(0, totalH - errH);

    if (okH > 0) {
      bars += `<rect x="${x + 1}" y="${padT + plotH - totalH}" width="${w}" height="${okH}" rx="1.5" fill="var(--accent)" opacity="0.28"/>`;
    }
    if (errH > 0) {
      bars += `<rect x="${x + 1}" y="${padT + plotH - errH}" width="${w}" height="${errH}" rx="1.5" fill="var(--err)" opacity="0.88"/>`;
    }

    const cx = x + bw / 2;
    if (b.p95 !== null) p95Pts.push(`${cx.toFixed(1)},${yLat(b.p95).toFixed(1)}`);
    if (b.p99 !== null) p99Pts.push(`${cx.toFixed(1)},${yLat(b.p99).toFixed(1)}`);

    bars += `<rect data-idx="${i}" class="tl-hit" x="${x}" y="${padT}" width="${bw}" height="${plotH}" fill="transparent" style="cursor:pointer"/>`;

    if (i % labelEvery === 0 || i === buckets.length - 1) {
      xLabels += `<text x="${cx}" y="${height - 8}" text-anchor="middle" font-size="10" fill="var(--text-dim)" class="mono">${fmtClock(b.startMs).slice(0, 5)}</text>`;
    }
  });

  const p95Path =
    p95Pts.length > 1
      ? `<polyline points="${p95Pts.join(' ')}" fill="none" stroke="var(--p95)" stroke-width="1.8" stroke-linejoin="round"/>`
      : '';
  const p99Path =
    p99Pts.length > 1
      ? `<polyline points="${p99Pts.join(' ')}" fill="none" stroke="var(--p99)" stroke-width="1.8" stroke-dasharray="4,2" stroke-linejoin="round"/>`
      : '';

  container.innerHTML = `<svg viewBox="0 0 ${width} ${height}" height="${height}">
    ${grid}
    ${bars}
    ${p95Path}
    ${p99Path}
    ${xLabels}
  </svg>`;

  container.querySelectorAll('.tl-hit').forEach((el) => {
    const idx = Number((el as HTMLElement).dataset.idx);
    const b = buckets[idx];
    el.addEventListener('mousemove', (e) => {
      const srcBreak = Object.entries(b.errorsBySource)
        .filter(([, n]) => (n ?? 0) > 0)
        .map(([s, n]) => `${SOURCE_META[s as keyof typeof SOURCE_META].short}: ${n}`)
        .join(' · ');
      tooltip.show(
        e as MouseEvent,
        `<div class="mono" style="font-weight:700;margin-bottom:3px">${fmtClock(b.startMs)} – ${fmtClock(b.endMs)}</div>
         <div>总事件：<b>${b.total}</b> · 异常：<b style="color:var(--err)">${b.errors}</b></div>
         ${srcBreak ? `<div style="color:var(--text-muted)">异常源：${esc(srcBreak)}</div>` : ''}
         <div>P50: ${fmtMs(b.p50)} · <span style="color:var(--p95)">P95: ${fmtMs(b.p95)}</span> · <span style="color:var(--p99)">P99: ${fmtMs(b.p99)}</span></div>`,
      );
    });
    el.addEventListener('mouseleave', () => tooltip.hide());
    if (onSelectBucket) {
      el.addEventListener('click', () => onSelectBucket(b));
    }
  });
}

export function renderStatusDistribution(
  container: HTMLElement,
  dist: StatusDistribution,
  onClickCode?: (codeOrClass: string) => void,
): void {
  if (dist.total === 0) {
    container.innerHTML = '<div class="empty-state">当前日志未包含 HTTP 状态码。</div>';
    return;
  }

  const c = dist.classes;
  const segs: Array<{ label: string; count: number; color: string; key: string }> = [
    { label: '2xx', count: c['2xx'], color: 'var(--ok)', key: '2xx' },
    { label: '3xx', count: c['3xx'], color: '#38bdf8', key: '3xx' },
    { label: '4xx', count: c['4xx'], color: 'var(--warn)', key: '4xx' },
    { label: '5xx', count: c['5xx'], color: 'var(--err)', key: '5xx' },
  ].filter((s) => s.count > 0);

  const barHtml = segs
    .map((s) => {
      const pct = (s.count / dist.total) * 100;
      return `<div class="status-seg" data-filter="${s.key}" style="width:${pct.toFixed(2)}%;background:${s.color}" title="${s.label}: ${s.count} (${pct.toFixed(1)}%)"></div>`;
    })
    .join('');

  const summaryRow = segs
    .map((s) => {
      const pct = ((s.count / dist.total) * 100).toFixed(1);
      return `<span style="display:inline-flex;align-items:center;gap:5px;font-size:11.5px;color:var(--text-muted)">
        <span class="legend-dot" style="background:${s.color}"></span>
        <b class="mono" style="color:var(--text)">${s.label}</b> ${s.count.toLocaleString()} (${pct}%)
      </span>`;
    })
    .join('');

  const chipsHtml = dist.codes
    .slice(0, 10)
    .map((item) => {
      const cls = item.code >= 500 ? 's5' : item.code >= 400 ? 's4' : item.code >= 200 && item.code < 300 ? 's2' : '';
      return `<button type="button" class="code-chip ${cls}" data-code="${item.code}">
        <span>${item.code}</span>
        <span style="color:var(--text-muted)">${item.count.toLocaleString()}</span>
      </button>`;
    })
    .join('');

  container.innerHTML = `
    <div class="status-bar">${barHtml}</div>
    <div style="display:flex;flex-wrap:wrap;gap:12px;margin-bottom:10px">${summaryRow}</div>
    <div class="status-chips">${chipsHtml}</div>
  `;

  if (onClickCode) {
    container.querySelectorAll('[data-filter]').forEach((el) => {
      el.addEventListener('click', () => onClickCode((el as HTMLElement).dataset.filter || ''));
    });
    container.querySelectorAll('[data-code]').forEach((el) => {
      el.addEventListener('click', () => onClickCode((el as HTMLElement).dataset.code || ''));
    });
  }
}

export function renderHistogramSvg(
  container: HTMLElement,
  buckets: LatencyHistogramBucket[],
  globalStats: LatencyStats | null,
  tooltip: TooltipController,
): void {
  const total = buckets.reduce((a, b) => a + b.count, 0);
  if (total === 0) {
    container.innerHTML = '<div class="empty-state">未提取到延迟耗时数据。</div>';
    return;
  }

  const width = Math.max(380, container.clientWidth || 460);
  const height = 165;
  const padL = 36;
  const padR = 12;
  const padT = 14;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxC = Math.max(1, ...buckets.map((b) => b.count));
  const bw = plotW / buckets.length;

  let content = '';
  for (let i = 0; i <= 3; i++) {
    const y = padT + (plotH * i) / 3;
    const v = Math.round(maxC * (1 - i / 3));
    content += `<line x1="${padL}" y1="${y}" x2="${padL + plotW}" y2="${y}" stroke="var(--border)" stroke-dasharray="2,2"/>`;
    content += `<text x="${padL - 5}" y="${y + 3}" text-anchor="end" font-size="9.5" fill="var(--text-dim)" class="mono">${v}</text>`;
  }

  buckets.forEach((b, i) => {
    const x = padL + i * bw;
    const w = Math.max(4, bw - 5);
    const totalH = (b.count / maxC) * plotH;
    const errH = (b.errorCount / maxC) * plotH;
    const okH = Math.max(0, totalH - errH);
    const yTop = padT + plotH - totalH;

    if (okH > 0) {
      content += `<rect x="${x + 2.5}" y="${yTop}" width="${w}" height="${okH}" rx="2" fill="var(--p50)" opacity="0.72"/>`;
    }
    if (errH > 0) {
      content += `<rect x="${x + 2.5}" y="${padT + plotH - errH}" width="${w}" height="${errH}" rx="2" fill="var(--err)" opacity="0.9"/>`;
    }
    content += `<rect class="hist-hit" data-idx="${i}" x="${x}" y="${padT}" width="${bw}" height="${plotH}" fill="transparent"/>`;
    content += `<text x="${x + bw / 2}" y="${height - 14}" text-anchor="middle" font-size="9" fill="var(--text-dim)" class="mono">${esc(b.label.replace('ms', ''))}</text>`;
  });

  if (globalStats) {
    content += `<text x="${padL + plotW}" y="${padT + 8}" text-anchor="end" font-size="9.5" fill="var(--text-muted)" class="mono">P50 ${fmtMs(globalStats.p50)} · P95 ${fmtMs(globalStats.p95)} · P99 ${fmtMs(globalStats.p99)}</text>`;
  }

  container.innerHTML = `<svg viewBox="0 0 ${width} ${height}" height="${height}">${content}</svg>`;
  container.querySelectorAll('.hist-hit').forEach((el) => {
    const b = buckets[Number((el as HTMLElement).dataset.idx)];
    el.addEventListener('mousemove', (e) => {
      const pct = ((b.count / total) * 100).toFixed(1);
      tooltip.show(
        e as MouseEvent,
        `<div class="mono" style="font-weight:700">${esc(b.label)}</div>
         <div>请求/SQL数：<b>${b.count.toLocaleString()}</b> (${pct}%)</div>
         <div>含异常数：<b style="color:var(--err)">${b.errorCount.toLocaleString()}</b></div>`,
      );
    });
    el.addEventListener('mouseleave', () => tooltip.hide());
  });
}

export function renderWaterfallSvg(
  container: HTMLElement,
  rows: WaterfallRow[],
  slowThresholdMs: number,
  tooltip: TooltipController,
  onClickRow?: (row: WaterfallRow) => void,
): void {
  if (rows.length === 0) {
    container.innerHTML = '<div class="empty-state">当前日志未包含可聚类的延迟分布数据。</div>';
    return;
  }

  const labelW = 300;
  const statsW = 240;
  const width = Math.max(820, container.clientWidth || 980);
  const trackW = Math.max(240, width - labelW - statsW - 24);
  const rowH = 30;
  const padT = 26;
  const padB = 14;
  const height = padT + rows.length * rowH + padB;

  const maxP99OrMax = Math.max(
    slowThresholdMs * 1.5,
    ...rows.map((r) => Math.max(r.stats.p99 * 1.15, Math.min(r.stats.max, r.stats.p99 * 1.5))),
  );

  // Use sqrt scale when range is huge (>20x) so P50 remains visible alongside multi-second P99
  const useLog = maxP99OrMax >= 2000;
  const scale = (ms: number): number => {
    const clamped = Math.max(0, Math.min(ms, maxP99OrMax));
    if (!useLog) return (clamped / maxP99OrMax) * trackW;
    return (Math.log10(clamped + 10) - 1) / (Math.log10(maxP99OrMax + 10) - 1) * trackW;
  };

  const trackX = labelW;
  const tickValues = useLog
    ? [10, 50, 100, 250, 500, 1000, 3000, 10000].filter((v) => v <= maxP99OrMax * 1.02)
    : [0, 0.25, 0.5, 0.75, 1].map((f) => Math.round(maxP99OrMax * f));

  let header = `<text x="6" y="15" font-size="10.5" font-weight="700" fill="var(--text-muted)">接口 / SQL 模板（来源）</text>`;
  header += `<text x="${trackX + trackW + 14}" y="15" font-size="10.5" font-weight="700" fill="var(--text-muted)">P50 / P95 / P99 · 次数 · 错误率</text>`;

  let grid = '';
  for (const tv of tickValues) {
    const x = trackX + scale(tv);
    grid += `<line x1="${x}" y1="${padT - 4}" x2="${x}" y2="${height - padB}" stroke="var(--border)" stroke-dasharray="2,3" stroke-width="1"/>`;
    grid += `<text x="${x}" y="15" text-anchor="middle" font-size="9.5" fill="var(--text-dim)" class="mono">${fmtMs(tv)}</text>`;
  }

  // SLO reference lines
  if (slowThresholdMs <= maxP99OrMax) {
    const sx = trackX + scale(slowThresholdMs);
    grid += `<line x1="${sx}" y1="${padT - 4}" x2="${sx}" y2="${height - padB}" stroke="var(--warn)" stroke-width="1.2" stroke-dasharray="4,2" opacity="0.75"/>`;
  }

  let body = '';
  rows.forEach((row, idx) => {
    const y = padT + idx * rowH;
    const cy = y + rowH / 2;
    const xMin = trackX + scale(row.stats.min);
    const xP50 = trackX + scale(row.stats.p50);
    const xP95 = trackX + scale(row.stats.p95);
    const xP99 = trackX + scale(row.stats.p99);
    const xMax = trackX + scale(row.stats.max);
    const srcMeta = SOURCE_META[row.source];
    const shortLabel = row.label.length > 36 ? `${row.label.slice(0, 35)}…` : row.label;

    body += `<g class="wf-row" data-idx="${idx}" style="cursor:pointer">`;
    body += `<rect x="0" y="${y}" width="${width}" height="${rowH}" fill="${idx % 2 === 0 ? 'transparent' : 'rgba(148,163,184,0.035)'}"/>`;
    body += `<rect x="4" y="${cy - 8}" width="32" height="16" rx="3" fill="${srcMeta.color}" opacity="0.18"/>`;
    body += `<text x="20" y="${cy + 3.5}" text-anchor="middle" font-size="9.5" font-weight="700" fill="${srcMeta.color}" class="mono">${srcMeta.short}</text>`;
    body += `<text x="42" y="${cy + 3.5}" font-size="11" fill="var(--text)" class="mono">${esc(shortLabel)}</text>`;

    // Min–Max whisker
    body += `<line x1="${xMin}" y1="${cy}" x2="${xMax}" y2="${cy}" stroke="var(--text-dim)" stroke-width="1.5" opacity="0.55"/>`;
    body += `<line x1="${xMin}" y1="${cy - 4}" x2="${xMin}" y2="${cy + 4}" stroke="var(--text-dim)" stroke-width="1.2"/>`;
    body += `<line x1="${xMax}" y1="${cy - 4}" x2="${xMax}" y2="${cy + 4}" stroke="var(--text-dim)" stroke-width="1.2"/>`;

    // Min -> P50 bar
    body += `<rect x="${xMin}" y="${cy - 4}" width="${Math.max(2, xP50 - xMin)}" height="8" rx="2" fill="var(--p50)" opacity="0.45"/>`;
    // P50 -> P95 bar
    body += `<rect x="${xP50}" y="${cy - 5}" width="${Math.max(2, xP95 - xP50)}" height="10" rx="2" fill="var(--p95)" opacity="0.72"/>`;
    // P95 -> P99 bar
    body += `<rect x="${xP95}" y="${cy - 5.5}" width="${Math.max(2, xP99 - xP95)}" height="11" rx="2" fill="var(--p99)" opacity="0.9"/>`;

    // Percentile markers
    body += `<circle cx="${xP50}" cy="${cy}" r="3.2" fill="var(--p50)" stroke="var(--bg-card)" stroke-width="1"/>`;
    body += `<circle cx="${xP95}" cy="${cy}" r="3.4" fill="var(--p95)" stroke="var(--bg-card)" stroke-width="1"/>`;
    body += `<circle cx="${xP99}" cy="${cy}" r="3.8" fill="var(--p99)" stroke="var(--bg-card)" stroke-width="1"/>`;

    // Right stats summary
    const errColor = row.errorRate >= 10 ? 'var(--err)' : row.errorRate > 0 ? 'var(--warn)' : 'var(--ok)';
    body += `<text x="${trackX + trackW + 14}" y="${cy + 3.5}" font-size="10.5" class="mono" fill="var(--text-muted)">`;
    body += `<tspan fill="var(--p50)">${fmtMs(row.stats.p50)}</tspan> / `;
    body += `<tspan fill="var(--p95)">${fmtMs(row.stats.p95)}</tspan> / `;
    body += `<tspan fill="var(--p99)" font-weight="700">${fmtMs(row.stats.p99)}</tspan>`;
    body += `<tspan fill="var(--text-dim)"> · ${row.count}</tspan>`;
    body += `<tspan fill="${errColor}"> · ${row.errorRate}%</tspan>`;
    body += `</text>`;
    body += `</g>`;
  });

  container.innerHTML = `<svg viewBox="0 0 ${width} ${height}" height="${height}">
    ${header}
    ${grid}
    ${body}
  </svg>`;

  container.querySelectorAll('.wf-row').forEach((el) => {
    const row = rows[Number((el as HTMLElement).dataset.idx)];
    el.addEventListener('mousemove', (e) => {
      const s = row.stats;
      tooltip.show(
        e as MouseEvent,
        `<div class="mono" style="font-weight:700;word-break:break-all;margin-bottom:4px">${esc(row.label)}</div>
         <div>来源：${SOURCE_META[row.source].label} · 次数：<b>${row.count}</b> · 错误率：<b style="color:${row.errorRate > 0 ? 'var(--err)' : 'var(--ok)'}">${row.errorRate}%</b> (${row.errorCount})</div>
         <div class="mono" style="margin-top:3px">Min ${fmtMs(s.min)} · Avg ${fmtMs(s.avg)} · Max ${fmtMs(s.max)}</div>
         <div class="mono"><span style="color:var(--p50)">P50 ${fmtMs(s.p50)}</span> · <span style="color:var(--p95)">P95 ${fmtMs(s.p95)}</span> · <span style="color:var(--p99)">P99 ${fmtMs(s.p99)}</span></div>`,
      );
    });
    el.addEventListener('mouseleave', () => tooltip.hide());
    if (onClickRow) {
      el.addEventListener('click', () => onClickRow(row));
    }
  });
}

export function sparklineSvg(values: number[], color = 'var(--err)'): string {
  if (!values || values.length === 0) return '';
  const w = 96;
  const h = 22;
  const max = Math.max(1, ...values);
  const bw = w / values.length;
  let bars = '';
  for (let i = 0; i < values.length; i++) {
    const v = values[i];
    if (v <= 0) {
      bars += `<rect x="${(i * bw).toFixed(1)}" y="${h - 2}" width="${Math.max(1.5, bw - 1).toFixed(1)}" height="1.5" fill="var(--border)"/>`;
    } else {
      const bh = Math.max(3, (v / max) * (h - 2));
      bars += `<rect x="${(i * bw).toFixed(1)}" y="${(h - bh).toFixed(1)}" width="${Math.max(1.5, bw - 1).toFixed(1)}" height="${bh.toFixed(1)}" rx="0.8" fill="${color}" opacity="0.85"/>`;
    }
  }
  return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" style="flex-shrink:0">${bars}</svg>`;
}
