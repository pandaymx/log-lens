import { analyzeLogs } from '../core/analyzer.ts';
import { redactText } from '../core/redactor.ts';
import { generateMarkdownSummary, generateRedactedJson } from '../core/summary.ts';
import {
  DEFAULT_REDACTION_CONFIG,
  SOURCE_META,
  type AnalysisProgress,
  type AnalysisResult,
  type LogInput,
  type LogRecord,
  type LogSourceType,
  type RedactionConfig,
  type RedactionType,
  type RootCauseCluster,
  type WaterfallRow,
} from '../core/types.ts';
import { getPresetSample, type SamplePresetId } from '../samples/generator.ts';
import {
  fmtMs,
  renderHistogramSvg,
  renderStatusDistribution,
  renderTimelineSvg,
  renderWaterfallSvg,
  sparklineSvg,
  type TooltipController,
} from './charts.ts';
import { VirtualList } from './virtualList.ts';

declare const __LOG_LENS_WORKER_CODE__: string | undefined;

type TabId = 'overview' | 'clusters' | 'explorer' | 'summary';

interface AppState {
  inputs: LogInput[];
  result: AnalysisResult | null;
  recordById: Map<number, LogRecord>;
  activeTab: TabId;
  slowThresholdMs: number;
  selectedClusterId: string | null;
  selectedLogId: number | null;
  inspectorRedacted: boolean;
  waterfallSort: 'p99' | 'p95' | 'p50' | 'count' | 'errorRate';
  clusterSearch: string;
  clusterSource: string;
  clusterSort: 'severity' | 'count' | 'p99' | 'recent';
  logSearch: string;
  logSource: string;
  logLevel: string;
  logStatus: string;
  logClusterId: string | null;
  logTimeWindow: [number, number] | null;
  redactionConfig: RedactionConfig;
  summaryTopN: number;
  currentMarkdown: string;
  theme: 'dark' | 'light';
}

const state: AppState = {
  inputs: [],
  result: null,
  recordById: new Map(),
  activeTab: 'overview',
  slowThresholdMs: 200,
  selectedClusterId: null,
  selectedLogId: null,
  inspectorRedacted: true,
  waterfallSort: 'p99',
  clusterSearch: '',
  clusterSource: 'all',
  clusterSort: 'severity',
  logSearch: '',
  logSource: 'all',
  logLevel: 'all',
  logStatus: '',
  logClusterId: null,
  logTimeWindow: null,
  redactionConfig: { ...DEFAULT_REDACTION_CONFIG },
  summaryTopN: 10,
  currentMarkdown: '',
  theme: 'dark',
};

const $ = <T extends HTMLElement = HTMLElement>(id: string): T =>
  document.getElementById(id) as T;

function esc(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtShortTime(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return '—';
  const d = new Date(ms);
  const p = (n: number, l = 2) => String(n).padStart(l, '0');
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

function renderRedactedHtml(raw: string): { html: string; count: number } {
  const res = redactText(raw, state.redactionConfig);
  if (res.spans.length === 0) {
    return { html: esc(res.text), count: 0 };
  }
  let html = '';
  let cursor = 0;
  for (const sp of res.spans) {
    if (sp.start > cursor) html += esc(res.text.slice(cursor, sp.start));
    html += `<span class="red-mark" title="已脱敏：${sp.type}">${esc(res.text.slice(sp.start, sp.end))}</span>`;
    cursor = sp.end;
  }
  if (cursor < res.text.length) html += esc(res.text.slice(cursor));
  return { html, count: res.totalRedactions };
}

let toastTimer: number | null = null;
function showToast(msg: string): void {
  const el = $('toast');
  el.textContent = msg;
  el.classList.add('show');
  if (toastTimer !== null) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el.classList.remove('show'), 2400);
}

// Tooltip controller
const tooltipEl = $('chartTooltip');
const tooltip: TooltipController = {
  show(evt: MouseEvent, html: string) {
    tooltipEl.innerHTML = html;
    tooltipEl.style.display = 'block';
    const x = Math.min(window.innerWidth - 360, evt.clientX + 14);
    const y = Math.min(window.innerHeight - 160, evt.clientY + 14);
    tooltipEl.style.left = `${Math.max(8, x)}px`;
    tooltipEl.style.top = `${Math.max(8, y)}px`;
  },
  hide() {
    tooltipEl.style.display = 'none';
  },
};

// Web Worker with graceful main-thread fallback
let worker: Worker | null = null;
let workerReqSeq = 1;
const workerCallbacks = new Map<number, { resolve: (v: AnalysisResult) => void; reject: (e: Error) => void }>();

function ensureWorker(): Worker | null {
  if (worker) return worker;
  try {
    const code = typeof __LOG_LENS_WORKER_CODE__ !== 'undefined' ? __LOG_LENS_WORKER_CODE__ : '';
    if (!code) return null;
    const blob = new Blob([code], { type: 'text/javascript' });
    const url = URL.createObjectURL(blob);
    worker = new Worker(url);
    worker.onmessage = (evt: MessageEvent) => {
      const msg = evt.data;
      if (msg.type === 'progress') {
        updateProgress(msg.progress);
        return;
      }
      const cb = workerCallbacks.get(msg.id);
      if (!cb) return;
      workerCallbacks.delete(msg.id);
      if (msg.type === 'error') {
        cb.reject(new Error(msg.error || 'Worker analysis failed'));
      } else {
        cb.resolve(msg.result);
      }
    };
    worker.onerror = () => {
      // Fallback to main thread on next call
      worker = null;
      for (const [, cb] of workerCallbacks) {
        cb.reject(new Error('WORKER_UNAVAILABLE'));
      }
      workerCallbacks.clear();
    };
    return worker;
  } catch {
    return null;
  }
}

function updateProgress(p: AnalysisProgress): void {
  const bar = $('progressBar');
  if (p.phase === 'done') {
    bar.classList.remove('active');
    return;
  }
  bar.classList.add('active');
  $('progressFill').style.width = `${p.percent}%`;
  $('progressText').textContent = p.detail;
}

async function runAnalysis(inputs: LogInput[]): Promise<void> {
  if (inputs.length === 0) return;
  state.inputs = inputs;
  updateProgress({ phase: 'parsing', percent: 8, detail: `正在准备解析 ${inputs.length} 个日志文件…` });

  const options = { slowThresholdMs: state.slowThresholdMs, timelineBuckets: 36, waterfallLimit: 25 };
  let result: AnalysisResult;

  const w = ensureWorker();
  if (w) {
    try {
      result = await new Promise<AnalysisResult>((resolve, reject) => {
        const id = workerReqSeq++;
        workerCallbacks.set(id, { resolve, reject });
        w.postMessage({ id, type: 'analyze', inputs, options });
      });
    } catch {
      result = analyzeLogs(inputs, options, updateProgress);
    }
  } else {
    // Yield once so progress bar paints cleanly
    await new Promise((r) => setTimeout(r, 16));
    result = analyzeLogs(inputs, options, updateProgress);
  }

  updateProgress({ phase: 'done', percent: 100, detail: '' });
  applyResult(result);
}

function applyResult(result: AnalysisResult): void {
  state.result = result;
  state.recordById = new Map(result.records.map((r) => [r.id, r]));
  state.selectedClusterId = result.clusters[0]?.id ?? null;
  state.selectedLogId = null;
  state.logClusterId = null;
  state.logTimeWindow = null;

  $('emptyHero').hidden = true;
  $('workspace').hidden = false;
  ($('btnQuickSummary') as HTMLButtonElement).disabled = false;

  $('tabClusterCount').textContent = String(result.clusterCount);
  $('tabRecordCount').textContent = result.totalRecords.toLocaleString();

  populateSourceDropdowns(result);
  renderFilesBar(result);
  renderOverview();
  renderClustersTab();
  renderExplorerTab();
  renderSummaryTab();

  showToast(`已聚出 ${result.clusterCount} 类根因（${result.elapsedMs}ms · 降噪比 ${result.noiseReductionRatio}%）`);
}

function populateSourceDropdowns(result: AnalysisResult): void {
  const sources = Object.keys(result.sourceCounts) as LogSourceType[];
  const opts =
    '<option value="all">全部日志源</option>' +
    sources
      .map((s) => `<option value="${s}">${SOURCE_META[s].label} (${result.sourceCounts[s]})</option>`)
      .join('');
  $('clusterSourceFilter').innerHTML = opts;
  $('logSourceFilter').innerHTML = opts;
}

function renderFilesBar(result: AnalysisResult): void {
  const pills = result.files
    .map((f) => {
      const src = f.sourceOverride ?? f.detectedSource;
      const meta = SOURCE_META[src];
      return `<span class="file-pill">
        <span class="src-dot" style="background:${meta.color}"></span>
        <span class="mono" style="font-weight:600">${esc(f.fileName)}</span>
        <span class="badge badge-src">${meta.short}</span>
        <span class="meta num">${f.rawLines.toLocaleString()}行 / 异常${f.errorCount.toLocaleString()}</span>
      </span>`;
    })
    .join('');
  $('filePills').innerHTML = pills;
}

function switchTab(tab: TabId): void {
  state.activeTab = tab;
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.classList.toggle('active', (btn as HTMLElement).dataset.tab === tab);
  });
  document.querySelectorAll('.panel').forEach((p) => {
    p.classList.toggle('active', p.id === `panel-${tab}`);
  });
  if (state.result) {
    if (tab === 'overview') renderChartsOnly();
    if (tab === 'explorer') virtualList?.refresh();
    if (tab === 'summary') renderSummaryTab();
  }
}

function renderOverview(): void {
  const r = state.result;
  if (!r) return;

  const p50 = r.latencyStats ? fmtMs(r.latencyStats.p50) : '—';
  const p95 = r.latencyStats ? fmtMs(r.latencyStats.p95) : '—';
  const p99 = r.latencyStats ? fmtMs(r.latencyStats.p99) : '—';
  const s5Pct =
    r.statusDistribution.total > 0
      ? `${((r.statusDistribution.classes['5xx'] / r.statusDistribution.total) * 100).toFixed(1)}%`
      : '—';

  $('kpiGrid').innerHTML = `
    <div class="kpi-card">
      <div class="kpi-label">日志总行数 / 解析事件</div>
      <div class="kpi-value num">${r.totalRawLines.toLocaleString()}</div>
      <div class="kpi-sub">${r.totalRecords.toLocaleString()} 条事件 · ${r.files.length} 个文件 · ${r.elapsedMs}ms</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">异常与慢请求数</div>
      <div class="kpi-value err num">${r.totalErrors.toLocaleString()}</div>
      <div class="kpi-sub">5xx 占比 ${s5Pct} · 慢阈值 ≥ ${r.slowThresholdMs}ms</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">根因指纹聚类数</div>
      <div class="kpi-value accent num">${r.clusterCount}</div>
      <div class="kpi-sub">异常降噪比 <b style="color:var(--ok)">${r.noiseReductionRatio}%</b></div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">全局延迟 P50</div>
      <div class="kpi-value num">${p50}</div>
      <div class="kpi-sub">${r.latencyStats ? `n=${r.latencyStats.count.toLocaleString()} · Avg ${fmtMs(r.latencyStats.avg)}` : '无延迟字段'}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">全局延迟 P95</div>
      <div class="kpi-value warn num">${p95}</div>
      <div class="kpi-sub">${r.latencyStats ? `P90 ${fmtMs(r.latencyStats.p90)}` : '无延迟字段'}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">全局延迟 P99</div>
      <div class="kpi-value err num">${p99}</div>
      <div class="kpi-sub">${r.latencyStats ? `Max ${fmtMs(r.latencyStats.max)}` : '无延迟字段'}</div>
    </div>
  `;

  if (r.correlations.length > 0) {
    $('correlationList').innerHTML = r.correlations
      .map(
        (c) => `<div class="cor-card">
          <div>
            <div class="cor-title">⚠ ${esc(c.headline)}</div>
            <div class="cor-detail">${esc(c.detail)}</div>
          </div>
          <button type="button" class="btn btn-sm cor-jump" data-start="${c.windowStartMs}" data-end="${c.windowEndMs}">检视该时段</button>
        </div>`,
      )
      .join('');
    $('correlationList').querySelectorAll('.cor-jump').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = Number((btn as HTMLElement).dataset.start);
        const e = Number((btn as HTMLElement).dataset.end);
        state.logTimeWindow = [s, e];
        state.logLevel = 'ERRORS';
        ($('logLevelFilter') as HTMLSelectElement).value = 'ERRORS';
        switchTab('explorer');
        renderExplorerTab();
      });
    });
  } else {
    $('correlationList').innerHTML = '';
  }

  renderChartsOnly();

  // Top 5 preview
  const top5 = r.clusters.slice(0, 5);
  if (top5.length === 0) {
    $('topClustersPreview').innerHTML = '<div class="empty-state">未检测到异常或慢请求。</div>';
  } else {
    $('topClustersPreview').innerHTML = top5
      .map((c) => {
        const meta = SOURCE_META[c.source];
        return `<div class="cluster-item top-preview-item" data-id="${c.id}" style="margin-bottom:6px;padding:9px 12px">
          <div class="cluster-item-top">
            <div class="cluster-badges">
              <span class="badge badge-${c.level}">${c.level}</span>
              <span class="badge badge-src" style="color:${meta.color}">${meta.short}</span>
              <span class="badge badge-cat">${esc(c.category)}</span>
              <span class="mono" style="font-size:11px;color:var(--text-dim)">${c.id}</span>
            </div>
            <div style="display:flex;align-items:center;gap:10px">
              ${sparklineSvg(c.sparkline, c.level === 'WARN' ? 'var(--warn)' : 'var(--err)')}
              <span class="num" style="font-weight:700">${c.count}次</span>
            </div>
          </div>
          <div class="cluster-title" style="margin-bottom:2px">${esc(c.title)}</div>
          <div style="font-size:11.5px;color:var(--text-dim)">${esc(c.diagnosticHint)}</div>
        </div>`;
      })
      .join('');
    $('topClustersPreview').querySelectorAll('.top-preview-item').forEach((el) => {
      el.addEventListener('click', () => {
        state.selectedClusterId = (el as HTMLElement).dataset.id || null;
        switchTab('clusters');
        renderClustersTab();
      });
    });
  }
}

function getSortedWaterfallRows(): WaterfallRow[] {
  const rows = [...(state.result?.waterfallRows ?? [])];
  rows.sort((a, b) => {
    switch (state.waterfallSort) {
      case 'p95':
        return b.stats.p95 - a.stats.p95;
      case 'p50':
        return b.stats.p50 - a.stats.p50;
      case 'count':
        return b.count - a.count;
      case 'errorRate':
        return b.errorRate - a.errorRate || b.stats.p99 - a.stats.p99;
      default:
        return b.stats.p99 - a.stats.p99;
    }
  });
  return rows;
}

function renderChartsOnly(): void {
  const r = state.result;
  if (!r) return;
  renderTimelineSvg($('timelineChart'), r.timelineBuckets, tooltip, (bucket) => {
    state.logTimeWindow = [bucket.startMs, bucket.endMs];
    state.logLevel = 'all';
    ($('logLevelFilter') as HTMLSelectElement).value = 'all';
    switchTab('explorer');
    renderExplorerTab();
  });

  renderStatusDistribution($('statusChart'), r.statusDistribution, (codeOrClass) => {
    state.logStatus = codeOrClass;
    ($('logStatusFilter') as HTMLInputElement).value = codeOrClass;
    switchTab('explorer');
    renderExplorerTab();
  });

  renderHistogramSvg($('histogramChart'), r.latencyHistogram, r.latencyStats, tooltip);

  renderWaterfallSvg(
    $('waterfallChart'),
    getSortedWaterfallRows(),
    r.slowThresholdMs,
    tooltip,
    (row) => {
      const term = row.label.replace(/^SQL:\s*/, '').slice(0, 32);
      state.logSearch = term;
      ($('logSearch') as HTMLInputElement).value = term;
      switchTab('explorer');
      renderExplorerTab();
    },
  );
}

function getFilteredClusters(): RootCauseCluster[] {
  const r = state.result;
  if (!r) return [];
  const q = state.clusterSearch.trim().toLowerCase();
  const list = r.clusters.filter((c) => {
    if (state.clusterSource !== 'all' && !c.sources.includes(state.clusterSource as LogSourceType)) {
      return false;
    }
    if (q) {
      const hay = `${c.id} ${c.title} ${c.signature} ${c.category} ${c.sampleMessage} ${c.diagnosticHint}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  list.sort((a, b) => {
    switch (state.clusterSort) {
      case 'count':
        return b.count - a.count;
      case 'p99':
        return (b.latencyStats?.p99 ?? -1) - (a.latencyStats?.p99 ?? -1);
      case 'recent':
        return (b.lastSeenMs ?? 0) - (a.lastSeenMs ?? 0);
      default:
        return b.severityScore - a.severityScore || b.count - a.count;
    }
  });
  return list;
}

function renderClustersTab(): void {
  const list = getFilteredClusters();
  $('clusterFilterMeta').textContent = `显示 ${list.length} / ${state.result?.clusterCount ?? 0} 类根因`;

  if (list.length === 0) {
    $('clusterList').innerHTML = '<div class="empty-state">无匹配的根因指纹聚类。</div>';
    $('clusterInspector').innerHTML = '<div class="empty-state">请调整筛选条件。</div>';
    return;
  }

  if (!state.selectedClusterId || !list.some((c) => c.id === state.selectedClusterId)) {
    state.selectedClusterId = list[0].id;
  }

  $('clusterList').innerHTML = list
    .map((c) => {
      const meta = SOURCE_META[c.source];
      const sel = c.id === state.selectedClusterId ? 'selected' : '';
      return `<div class="cluster-item ${sel}" data-id="${c.id}">
        <div class="cluster-item-top">
          <div class="cluster-badges">
            <span class="badge badge-${c.level}">${c.level}</span>
            <span class="badge badge-src" style="color:${meta.color}">${meta.short}</span>
            <span class="badge badge-cat">${esc(c.category)}</span>
            <span class="mono" style="font-size:10.5px;color:var(--text-dim)">${c.id}</span>
          </div>
          ${sparklineSvg(c.sparkline, c.level === 'WARN' ? 'var(--warn)' : 'var(--err)')}
        </div>
        <div class="cluster-title">${esc(c.title)}</div>
        <div class="cluster-stats">
          <span class="num"><b>${c.count.toLocaleString()}</b> 次 · 占异常 ${c.errorShare}%</span>
          <span class="mono">${c.latencyStats ? `P95 ${fmtMs(c.latencyStats.p95)} · P99 ${fmtMs(c.latencyStats.p99)}` : fmtShortTime(c.lastSeenMs).slice(6, 14)}</span>
        </div>
      </div>`;
    })
    .join('');

  $('clusterList').querySelectorAll('.cluster-item').forEach((el) => {
    el.addEventListener('click', () => {
      state.selectedClusterId = (el as HTMLElement).dataset.id || null;
      $('clusterList').querySelectorAll('.cluster-item').forEach((x) => {
        x.classList.toggle('selected', (x as HTMLElement).dataset.id === state.selectedClusterId);
      });
      renderClusterInspector();
    });
  });

  renderClusterInspector();
}

function renderClusterInspector(): void {
  const c = state.result?.clusters.find((x) => x.id === state.selectedClusterId);
  if (!c) {
    $('clusterInspector').innerHTML = '<div class="empty-state">请选择左侧聚类。</div>';
    return;
  }

  const samples = c.sampleIds
    .map((id) => state.recordById.get(id))
    .filter((x): x is LogRecord => Boolean(x))
    .slice(0, 4);

  const samplesHtml = samples
    .map((s, idx) => {
      const display = state.inspectorRedacted ? renderRedactedHtml(s.raw) : { html: esc(s.raw), count: 0 };
      const tag = idx === 0 && s.latencyMs !== null ? `代表样本 #1（耗时 ${fmtMs(s.latencyMs)}）` : `代表样本 #${idx + 1}`;
      return `<div style="margin-top:8px">
        <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--text-dim)">
          <span>${tag} · <span class="mono">${esc(s.fileName)}:${s.lineStart}</span></span>
          <span class="mono">${fmtShortTime(s.timestampMs)}</span>
        </div>
        <pre class="code-block">${display.html}</pre>
      </div>`;
    })
    .join('');

  const statusChips = Object.entries(c.statusCodes)
    .map(([code, cnt]) => `<span class="badge badge-src mono">${code}: ${cnt}</span>`)
    .join(' ');

  const framesHtml =
    c.topFrames.length > 0
      ? `<div style="margin:8px 0">
          <div style="font-size:11px;color:var(--text-muted);font-weight:600;margin-bottom:4px">指纹核心业务栈帧</div>
          <div class="code-block" style="padding:7px 10px">${c.topFrames.map((f, i) => `${i + 1}. ${esc(f)}`).join('\n')}</div>
        </div>`
      : '';

  $('clusterInspector').innerHTML = `
    <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <div>
        <div class="cluster-badges" style="margin-bottom:6px">
          <span class="badge badge-${c.level}">${c.level}</span>
          <span class="badge badge-cat">${esc(c.category)}</span>
          <span class="mono" style="font-weight:700;color:var(--accent)">${c.id}</span>
          ${statusChips}
        </div>
        <h3 style="margin:0;font-size:14.5px;line-height:1.4;word-break:break-word">${esc(c.title)}</h3>
      </div>
      <div style="display:flex;gap:6px">
        <button type="button" class="btn btn-sm" id="btnToggleInspectRed">${state.inspectorRedacted ? '显示原文' : '启用脱敏'}</button>
        <button type="button" class="btn btn-sm btn-primary" id="btnViewClusterLogs">查看全部 ${c.count} 条</button>
      </div>
    </div>

    <div style="display:flex;flex-wrap:wrap;gap:14px;margin-top:10px;font-size:11.5px;color:var(--text-muted)">
      <span>频次：<b class="num" style="color:var(--text)">${c.count.toLocaleString()}</b> (${c.errorShare}%)</span>
      <span>时间窗：<span class="mono">${fmtShortTime(c.firstSeenMs)} ～ ${fmtShortTime(c.lastSeenMs)}</span></span>
      ${c.latencyStats ? `<span class="mono">P50 ${fmtMs(c.latencyStats.p50)} · P95 ${fmtMs(c.latencyStats.p95)} · P99 ${fmtMs(c.latencyStats.p99)}</span>` : ''}
    </div>

    <div class="hint-box">
      <div style="font-weight:700;color:var(--accent);margin-bottom:2px">诊断建议（本地规则引擎）</div>
      <div>${esc(c.diagnosticHint)}</div>
    </div>

    <div style="font-size:11px;color:var(--text-dim);margin-bottom:6px">
      指纹签名：<span class="mono" style="word-break:break-all">${esc(c.signature)}</span>
    </div>

    ${framesHtml}
    <div style="font-size:11.5px;font-weight:700;margin-top:10px">代表样本日志（${state.inspectorRedacted ? '已按当前规则脱敏' : '本地原始文本'}）</div>
    ${samplesHtml}
  `;

  $('btnToggleInspectRed').addEventListener('click', () => {
    state.inspectorRedacted = !state.inspectorRedacted;
    renderClusterInspector();
  });
  $('btnViewClusterLogs').addEventListener('click', () => {
    state.logClusterId = c.id;
    state.logTimeWindow = null;
    state.logLevel = 'all';
    ($('logLevelFilter') as HTMLSelectElement).value = 'all';
    switchTab('explorer');
    renderExplorerTab();
  });
}

// Virtualized Log Explorer
let virtualList: VirtualList<LogRecord> | null = null;

function initVirtualList(): void {
  virtualList = new VirtualList<LogRecord>($('vlogViewport'), 30, (rec, _idx, el) => {
    const meta = SOURCE_META[rec.source];
    el.className = `vlog-row${rec.isError ? ' is-err' : ''}${rec.id === state.selectedLogId ? ' selected' : ''}`;
    const codeText = rec.statusCode !== null ? String(rec.statusCode) : '—';
    const codeColor =
      rec.statusCode !== null && rec.statusCode >= 500
        ? 'var(--err)'
        : rec.statusCode !== null && rec.statusCode >= 400
          ? 'var(--warn)'
          : 'var(--text-muted)';
    el.innerHTML = `
      <div class="cell-trunc" style="color:var(--text-dim)">${fmtShortTime(rec.timestampMs)}</div>
      <div style="color:${meta.color};font-weight:700">${meta.short}</div>
      <div><span class="badge badge-${rec.level}">${rec.level}</span></div>
      <div class="num" style="color:${codeColor}">${codeText}</div>
      <div class="num" style="color:${rec.latencyMs !== null && rec.latencyMs >= state.slowThresholdMs ? 'var(--warn)' : 'var(--text-muted)'}">${fmtMs(rec.latencyMs)}</div>
      <div class="cell-trunc">${rec.fingerprintId ? `<span style="color:var(--accent);margin-right:6px">[${rec.fingerprintId}]</span>` : ''}${esc(rec.message)}</div>
    `;
    el.onclick = () => {
      state.selectedLogId = rec.id;
      virtualList?.refresh();
      renderLogDetail(rec);
    };
  });
}

function renderLogDetail(rec: LogRecord): void {
  const box = $('logDetailBox');
  box.style.display = 'block';
  const red = renderRedactedHtml(rec.raw);
  box.innerHTML = `
    <div class="card-head" style="margin-bottom:6px">
      <div class="cluster-badges">
        <span class="badge badge-${rec.level}">${rec.level}</span>
        <span class="badge badge-src">${SOURCE_META[rec.source].label}</span>
        <span class="mono" style="font-size:11px;color:var(--text-dim)">${esc(rec.fileName)}:${rec.lineStart}-${rec.lineEnd}</span>
        ${rec.fingerprintId ? `<button type="button" class="btn btn-sm" id="btnJumpFp">打开聚类 ${rec.fingerprintId}</button>` : ''}
      </div>
      <span style="font-size:11px;color:var(--text-dim)">${red.count > 0 ? `已预览脱敏 ${red.count} 处敏感信息` : '无命中敏感字段'}</span>
    </div>
    <pre class="code-block" style="margin:0">${red.html}</pre>
  `;
  const btn = document.getElementById('btnJumpFp');
  if (btn && rec.fingerprintId) {
    btn.addEventListener('click', () => {
      state.selectedClusterId = rec.fingerprintId;
      switchTab('clusters');
      renderClustersTab();
    });
  }
}

function getFilteredLogs(): LogRecord[] {
  const r = state.result;
  if (!r) return [];
  let regex: RegExp | null = null;
  const rawQ = state.logSearch.trim();
  if (rawQ.startsWith('/') && rawQ.lastIndexOf('/') > 0) {
    const last = rawQ.lastIndexOf('/');
    try {
      regex = new RegExp(rawQ.slice(1, last), rawQ.slice(last + 1) || 'i');
    } catch {
      regex = null;
    }
  }
  const qLower = regex ? '' : rawQ.toLowerCase();
  const stFilter = state.logStatus.trim().toLowerCase();

  return r.records.filter((rec) => {
    if (state.logClusterId && rec.fingerprintId !== state.logClusterId) return false;
    if (state.logTimeWindow) {
      if (rec.timestampMs === null) return false;
      if (rec.timestampMs < state.logTimeWindow[0] || rec.timestampMs > state.logTimeWindow[1]) return false;
    }
    if (state.logSource !== 'all' && rec.source !== state.logSource) return false;
    if (state.logLevel === 'ERRORS' && !rec.isError) return false;
    else if (state.logLevel !== 'all' && state.logLevel !== 'ERRORS' && rec.level !== state.logLevel) return false;
    if (stFilter) {
      if (stFilter === '5xx' && !(rec.statusCode !== null && rec.statusCode >= 500)) return false;
      else if (stFilter === '4xx' && !(rec.statusCode !== null && rec.statusCode >= 400 && rec.statusCode < 500)) return false;
      else if (stFilter === '3xx' && !(rec.statusCode !== null && rec.statusCode >= 300 && rec.statusCode < 400)) return false;
      else if (stFilter === '2xx' && !(rec.statusCode !== null && rec.statusCode >= 200 && rec.statusCode < 300)) return false;
      else if (/^\d{3}$/.test(stFilter) && String(rec.statusCode) !== stFilter) return false;
    }
    if (regex) {
      if (!regex.test(rec.message) && !regex.test(rec.raw)) return false;
    } else if (qLower) {
      if (!rec.message.toLowerCase().includes(qLower) && !rec.raw.toLowerCase().includes(qLower) && !rec.fingerprintId.toLowerCase().includes(qLower)) {
        return false;
      }
    }
    return true;
  });
}

function renderExplorerTab(): void {
  if (!virtualList) initVirtualList();
  const banner = $('activeClusterFilterBanner');
  const chips: string[] = [];
  if (state.logClusterId) chips.push(`根因指纹: ${state.logClusterId}`);
  if (state.logTimeWindow) {
    chips.push(`时段: ${fmtShortTime(state.logTimeWindow[0]).slice(6, 14)} – ${fmtShortTime(state.logTimeWindow[1]).slice(6, 14)}`);
  }
  if (chips.length > 0) {
    banner.style.display = 'block';
    banner.innerHTML = `<span class="badge badge-cat">联动筛选：${esc(chips.join(' | '))}</span>`;
  } else {
    banner.style.display = 'none';
  }

  const filtered = getFilteredLogs();
  $('logCountMeta').textContent = `匹配 ${filtered.length.toLocaleString()} / ${state.result?.totalRecords.toLocaleString() ?? 0} 条`;
  virtualList?.setItems(filtered, true);
}

// Summary Studio
const RULE_LABELS: Array<{ key: keyof RedactionConfig; label: string }> = [
  { key: 'ips', label: 'IPv4 地址' },
  { key: 'phones', label: '手机号' },
  { key: 'emails', label: '邮箱' },
  { key: 'idCards', label: '身份证号' },
  { key: 'tokens', label: 'JWT / Bearer / Cookie' },
  { key: 'secrets', label: '密钥 / 密码 / DSN' },
  { key: 'internalDomains', label: '内网域名' },
  { key: 'pseudonymize', label: '一致性假名化 ([IP#1])' },
];

const AUDIT_LABELS: Record<RedactionType, string> = {
  ip: 'IP地址',
  phone: '手机号',
  email: '邮箱',
  idCard: '身份证',
  token: 'Token/JWT',
  secret: '密钥/密码',
  internalDomain: '内网域名',
};

function renderSummaryTab(): void {
  const r = state.result;
  if (!r) return;

  const rulesContainer = $('redactionRules');
  if (rulesContainer.childElementCount === 0) {
    rulesContainer.innerHTML = RULE_LABELS.map(
      (item) => `<label class="rule-chip">
        <input type="checkbox" data-rule="${item.key}" ${state.redactionConfig[item.key] ? 'checked' : ''} />
        <span>${item.label}</span>
      </label>`,
    ).join('');
    rulesContainer.querySelectorAll('input[data-rule]').forEach((input) => {
      input.addEventListener('change', () => {
        const key = (input as HTMLInputElement).dataset.rule as keyof RedactionConfig;
        state.redactionConfig[key] = (input as HTMLInputElement).checked;
        renderSummaryTab();
        if (state.activeTab === 'clusters') renderClusterInspector();
      });
    });
  }

  const out = generateMarkdownSummary(r, state.redactionConfig, state.summaryTopN);
  state.currentMarkdown = out.markdown;

  const badges = (Object.entries(out.countsByType) as Array<[RedactionType, number]>)
    .filter(([, n]) => n > 0)
    .map(([k, n]) => `<span class="badge badge-WARN">${AUDIT_LABELS[k]}: ${n}</span>`)
    .join('');

  $('redactionAuditBar').innerHTML = `
    <span class="badge badge-src" style="color:var(--ok);border-color:color-mix(in srgb,var(--ok) 40%,transparent)">
      共脱敏 ${out.totalRedactions} 处敏感信息
    </span>
    ${badges}
  `;

  // Highlight placeholders inside Markdown preview
  const highlighted = esc(out.markdown).replace(
    /\[(?:REDACTED_[A-Z]+|(?:IP|PHONE|EMAIL|IDCARD|TOKEN|JWT|SECRET|PWD|APIKEY|HOST)#\d+)\]/g,
    (m) => `<span class="red-mark">${m}</span>`,
  );
  $('summaryPreview').innerHTML = highlighted;
}

function downloadBlob(name: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// File reading with native .gz decompression
async function readFileToInput(file: File): Promise<LogInput> {
  if (file.name.toLowerCase().endsWith('.gz') && 'DecompressionStream' in window) {
    const stream = file.stream().pipeThrough(new DecompressionStream('gzip'));
    const text = await new Response(stream).text();
    return { fileName: file.name.replace(/\.gz$/i, ''), content: text, sourceHint: 'auto' };
  }
  const text = await file.text();
  return { fileName: file.name, content: text, sourceHint: 'auto' };
}

async function handleFiles(fileList: FileList | File[], append = false): Promise<void> {
  const files = Array.from(fileList);
  if (files.length === 0) return;
  updateProgress({ phase: 'parsing', percent: 5, detail: `正在读取 ${files.length} 个本地文件…` });
  try {
    const loaded = await Promise.all(files.map(readFileToInput));
    const combined = append ? [...state.inputs, ...loaded] : loaded;
    await runAnalysis(combined);
  } catch (err) {
    updateProgress({ phase: 'done', percent: 100, detail: '' });
    showToast(`读取文件失败：${err instanceof Error ? err.message : String(err)}`);
  }
}

async function loadPreset(presetId: SamplePresetId): Promise<void> {
  updateProgress({ phase: 'parsing', percent: 5, detail: '正在生成演练日志数据…' });
  await new Promise((r) => setTimeout(r, 16));
  const inputs = getPresetSample(presetId);
  await runAnalysis(inputs);
}

// Wire up events
let appendMode = false;
const fileInput = $('fileInput') as HTMLInputElement;

$('btnAddFiles').addEventListener('click', () => {
  appendMode = false;
  fileInput.click();
});
$('heroUploadBtn').addEventListener('click', () => {
  appendMode = false;
  fileInput.click();
});
$('btnAppendFiles').addEventListener('click', () => {
  appendMode = true;
  fileInput.click();
});
fileInput.addEventListener('change', () => {
  if (fileInput.files && fileInput.files.length > 0) {
    void handleFiles(fileInput.files, appendMode);
    fileInput.value = '';
  }
});

$('presetSelect').addEventListener('change', (e) => {
  const val = (e.target as HTMLSelectElement).value as SamplePresetId | '';
  if (val) {
    void loadPreset(val);
    (e.target as HTMLSelectElement).value = '';
  }
});
$('heroDemoBtn').addEventListener('click', () => void loadPreset('cascade'));
$('heroStressBtn').addEventListener('click', () => void loadPreset('stress50k'));

$('slowThreshold').addEventListener('change', (e) => {
  state.slowThresholdMs = Number((e.target as HTMLSelectElement).value) || 200;
  if (state.inputs.length > 0) {
    void runAnalysis(state.inputs);
  }
});

$('btnTheme').addEventListener('click', () => {
  state.theme = state.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', state.theme);
  $('btnTheme').textContent = state.theme === 'dark' ? '浅色' : '深色';
});

$('btnQuickSummary').addEventListener('click', () => {
  if (!state.result) return;
  switchTab('summary');
  renderSummaryTab();
});

$('btnClear').addEventListener('click', () => {
  state.inputs = [];
  state.result = null;
  state.recordById.clear();
  $('workspace').hidden = true;
  $('emptyHero').hidden = false;
  ($('btnQuickSummary') as HTMLButtonElement).disabled = true;
});

$('btnGotoClusters').addEventListener('click', () => {
  switchTab('clusters');
  renderClustersTab();
});

document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const tab = (btn as HTMLElement).dataset.tab as TabId;
    switchTab(tab);
  });
});

// Filters
$('waterfallSort').addEventListener('change', (e) => {
  state.waterfallSort = (e.target as HTMLSelectElement).value as AppState['waterfallSort'];
  renderChartsOnly();
});
$('clusterSearch').addEventListener('input', (e) => {
  state.clusterSearch = (e.target as HTMLInputElement).value;
  renderClustersTab();
});
$('clusterSourceFilter').addEventListener('change', (e) => {
  state.clusterSource = (e.target as HTMLSelectElement).value;
  renderClustersTab();
});
$('clusterSort').addEventListener('change', (e) => {
  state.clusterSort = (e.target as HTMLSelectElement).value as AppState['clusterSort'];
  renderClustersTab();
});

$('logSearch').addEventListener('input', (e) => {
  state.logSearch = (e.target as HTMLInputElement).value;
  renderExplorerTab();
});
$('logSourceFilter').addEventListener('change', (e) => {
  state.logSource = (e.target as HTMLSelectElement).value;
  renderExplorerTab();
});
$('logLevelFilter').addEventListener('change', (e) => {
  state.logLevel = (e.target as HTMLSelectElement).value;
  renderExplorerTab();
});
$('logStatusFilter').addEventListener('input', (e) => {
  state.logStatus = (e.target as HTMLInputElement).value;
  renderExplorerTab();
});
$('btnResetLogFilters').addEventListener('click', () => {
  state.logSearch = '';
  state.logSource = 'all';
  state.logLevel = 'all';
  state.logStatus = '';
  state.logClusterId = null;
  state.logTimeWindow = null;
  ($('logSearch') as HTMLInputElement).value = '';
  ($('logSourceFilter') as HTMLSelectElement).value = 'all';
  ($('logLevelFilter') as HTMLSelectElement).value = 'all';
  ($('logStatusFilter') as HTMLInputElement).value = '';
  renderExplorerTab();
});

// Summary actions
$('summaryTopN').addEventListener('change', (e) => {
  state.summaryTopN = Number((e.target as HTMLSelectElement).value) || 10;
  renderSummaryTab();
});
$('btnCopyMd').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(state.currentMarkdown);
    showToast('已复制脱敏排障 Markdown 摘要到剪贴板');
  } catch {
    showToast('剪贴板受限，请直接全选预览区复制或点击下载 .md');
  }
});
$('btnDownloadMd').addEventListener('click', () => {
  downloadBlob('log-lens-diagnosis-redacted.md', state.currentMarkdown, 'text/markdown;charset=utf-8');
  showToast('已导出脱敏报告 log-lens-diagnosis-redacted.md');
});
$('btnDownloadJson').addEventListener('click', () => {
  if (!state.result) return;
  const json = generateRedactedJson(state.result, state.redactionConfig, Math.max(20, state.summaryTopN));
  downloadBlob('log-lens-diagnosis-redacted.json', json, 'application/json;charset=utf-8');
  showToast('已导出脱敏结构化报告 .json');
});

// Paste modal
const openPaste = () => $('pasteModal').classList.add('open');
const closePaste = () => $('pasteModal').classList.remove('open');
$('btnPaste').addEventListener('click', openPaste);
$('btnClosePaste').addEventListener('click', closePaste);
$('btnCancelPaste').addEventListener('click', closePaste);
$('btnSubmitPaste').addEventListener('click', () => {
  const text = ($('pasteTextarea') as HTMLTextAreaElement).value;
  if (!text.trim()) {
    showToast('请先粘贴日志内容');
    return;
  }
  const fileName = ($('pasteName') as HTMLInputElement).value.trim() || 'pasted.log';
  const sourceHint = ($('pasteSourceHint') as HTMLSelectElement).value as LogSourceType | 'auto';
  closePaste();
  void runAnalysis([{ fileName, content: text, sourceHint }]);
});

// Global drag & drop
let dragDepth = 0;
window.addEventListener('dragenter', (e) => {
  e.preventDefault();
  dragDepth++;
  $('dragOverlay').classList.add('active');
});
window.addEventListener('dragover', (e) => {
  e.preventDefault();
});
window.addEventListener('dragleave', (e) => {
  e.preventDefault();
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) $('dragOverlay').classList.remove('active');
});
window.addEventListener('drop', (e) => {
  e.preventDefault();
  dragDepth = 0;
  $('dragOverlay').classList.remove('active');
  const files = e.dataTransfer?.files;
  if (files && files.length > 0) {
    void handleFiles(files, state.inputs.length > 0 && e.shiftKey);
  }
});

// Responsive chart re-render on resize
let resizeTimer: number | null = null;
window.addEventListener('resize', () => {
  if (!state.result || state.activeTab !== 'overview') return;
  if (resizeTimer !== null) window.clearTimeout(resizeTimer);
  resizeTimer = window.setTimeout(() => renderChartsOnly(), 120);
});
