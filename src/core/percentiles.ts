import type {
  LatencyBucketLabel,
  LatencyHistogramBucket,
  LatencyStats,
  LogRecord,
  LogSourceType,
  StatusDistribution,
  TimelineBucket,
  WaterfallRow,
} from './types.ts';

function percentileSorted(sorted: number[], p: number): number {
  const n = sorted.length;
  if (n === 0) return 0;
  if (n === 1) return sorted[0];
  const idx = (p / 100) * (n - 1);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  const frac = idx - lo;
  const val = sorted[lo] + (sorted[hi] - sorted[lo]) * frac;
  return Math.round(val * 100) / 100;
}

export function computeLatencyStats(values: number[]): LatencyStats | null {
  if (values.length === 0) return null;
  const sorted = Float64Array.from(values);
  sorted.sort();
  let sum = 0;
  for (let i = 0; i < sorted.length; i++) sum += sorted[i];
  const arr = Array.from(sorted);
  return {
    count: sorted.length,
    min: Math.round(sorted[0] * 100) / 100,
    p50: percentileSorted(arr, 50),
    p90: percentileSorted(arr, 90),
    p95: percentileSorted(arr, 95),
    p99: percentileSorted(arr, 99),
    max: Math.round(sorted[sorted.length - 1] * 100) / 100,
    avg: Math.round((sum / sorted.length) * 100) / 100,
  };
}

const HIST_DEFS: Array<{ label: LatencyBucketLabel; minMs: number; maxMs: number }> = [
  { label: '<10ms', minMs: 0, maxMs: 10 },
  { label: '10-50ms', minMs: 10, maxMs: 50 },
  { label: '50-100ms', minMs: 50, maxMs: 100 },
  { label: '100-250ms', minMs: 100, maxMs: 250 },
  { label: '250-500ms', minMs: 250, maxMs: 500 },
  { label: '500ms-1s', minMs: 500, maxMs: 1000 },
  { label: '1-3s', minMs: 1000, maxMs: 3000 },
  { label: '3-10s', minMs: 3000, maxMs: 10000 },
  { label: '>10s', minMs: 10000, maxMs: Number.POSITIVE_INFINITY },
];

export function buildLatencyHistogram(records: LogRecord[]): LatencyHistogramBucket[] {
  const buckets: LatencyHistogramBucket[] = HIST_DEFS.map((d) => ({
    ...d,
    count: 0,
    errorCount: 0,
  }));

  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    if (r.latencyMs === null || r.latencyMs < 0) continue;
    const ms = r.latencyMs;
    let idx = buckets.length - 1;
    if (ms < 10) idx = 0;
    else if (ms < 50) idx = 1;
    else if (ms < 100) idx = 2;
    else if (ms < 250) idx = 3;
    else if (ms < 500) idx = 4;
    else if (ms < 1000) idx = 5;
    else if (ms < 3000) idx = 6;
    else if (ms < 10000) idx = 7;
    buckets[idx].count++;
    if (r.isError) buckets[idx].errorCount++;
  }
  return buckets;
}

export function buildStatusDistribution(records: LogRecord[]): StatusDistribution {
  const classes = {
    '2xx': 0,
    '3xx': 0,
    '4xx': 0,
    '5xx': 0,
    other: 0,
  };
  const codeMap = new Map<number, number>();
  let total = 0;

  for (let i = 0; i < records.length; i++) {
    const code = records[i].statusCode;
    if (code === null || code < 100 || code > 599) continue;
    total++;
    if (code >= 200 && code < 300) classes['2xx']++;
    else if (code >= 300 && code < 400) classes['3xx']++;
    else if (code >= 400 && code < 500) classes['4xx']++;
    else if (code >= 500 && code < 600) classes['5xx']++;
    else classes.other++;
    codeMap.set(code, (codeMap.get(code) ?? 0) + 1);
  }

  const codes = Array.from(codeMap.entries())
    .map(([code, count]) => ({ code, count }))
    .sort((a, b) => b.count - a.count);

  return { total, classes, codes };
}

export function buildWaterfallRows(records: LogRecord[], limit = 25): WaterfallRow[] {
  const groups = new Map<
    string,
    { label: string; source: LogSourceType; values: number[]; errorCount: number }
  >();

  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    if (r.latencyMs === null || r.latencyMs < 0) continue;

    let key: string;
    let label: string;
    if (r.source === 'postgres' && r.sqlTemplate) {
      const compact = r.sqlTemplate.length > 72 ? `${r.sqlTemplate.slice(0, 72)}…` : r.sqlTemplate;
      key = `pg:${compact}`;
      label = `SQL: ${compact}`;
    } else if (r.normalizedPath) {
      const prefix = r.method ? `${r.method} ` : '';
      key = `${r.source}:${prefix}${r.normalizedPath}`;
      label = `${prefix}${r.normalizedPath}`;
    } else {
      const op = r.exceptionType || r.service || r.source;
      key = `${r.source}:${op}`;
      label = `${op}`;
    }

    let g = groups.get(key);
    if (!g) {
      g = { label, source: r.source, values: [], errorCount: 0 };
      groups.set(key, g);
    }
    g.values.push(r.latencyMs);
    if (r.isError) g.errorCount++;
  }

  const rows: WaterfallRow[] = [];
  for (const [key, g] of groups.entries()) {
    const stats = computeLatencyStats(g.values);
    if (!stats) continue;
    rows.push({
      key,
      label: g.label,
      source: g.source,
      count: stats.count,
      errorCount: g.errorCount,
      errorRate: stats.count > 0 ? Math.round((g.errorCount / stats.count) * 1000) / 10 : 0,
      stats,
    });
  }

  rows.sort((a, b) => b.stats.p99 - a.stats.p99 || b.count - a.count);
  return rows.slice(0, limit);
}

export function buildTimeline(records: LogRecord[], bucketCount = 36): {
  buckets: TimelineBucket[];
  startMs: number | null;
  endMs: number | null;
} {
  let minTs = Number.POSITIVE_INFINITY;
  let maxTs = Number.NEGATIVE_INFINITY;
  let withTs = 0;

  for (let i = 0; i < records.length; i++) {
    const ts = records[i].timestampMs;
    if (ts !== null && Number.isFinite(ts)) {
      withTs++;
      if (ts < minTs) minTs = ts;
      if (ts > maxTs) maxTs = ts;
    }
  }

  if (withTs === 0) {
    return { buckets: [], startMs: null, endMs: null };
  }

  if (maxTs <= minTs) {
    maxTs = minTs + 60_000;
  }

  const span = maxTs - minTs;
  const step = Math.max(1000, Math.ceil(span / bucketCount));
  const actualCount = Math.max(1, Math.min(bucketCount, Math.ceil(span / step) + 1));

  const buckets: TimelineBucket[] = [];
  const latencyLists: number[][] = [];
  for (let i = 0; i < actualCount; i++) {
    buckets.push({
      startMs: minTs + i * step,
      endMs: minTs + (i + 1) * step,
      total: 0,
      errors: 0,
      bySource: {},
      errorsBySource: {},
      p50: null,
      p95: null,
      p99: null,
    });
    latencyLists.push([]);
  }

  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    if (r.timestampMs === null || !Number.isFinite(r.timestampMs)) continue;
    let idx = Math.floor((r.timestampMs - minTs) / step);
    if (idx < 0) idx = 0;
    if (idx >= actualCount) idx = actualCount - 1;
    const b = buckets[idx];
    b.total++;
    b.bySource[r.source] = (b.bySource[r.source] ?? 0) + 1;
    if (r.isError) {
      b.errors++;
      b.errorsBySource[r.source] = (b.errorsBySource[r.source] ?? 0) + 1;
    }
    if (r.latencyMs !== null && r.latencyMs >= 0) {
      latencyLists[idx].push(r.latencyMs);
    }
  }

  for (let i = 0; i < actualCount; i++) {
    const vals = latencyLists[i];
    if (vals.length > 0) {
      const stats = computeLatencyStats(vals);
      if (stats) {
        buckets[i].p50 = stats.p50;
        buckets[i].p95 = stats.p95;
        buckets[i].p99 = stats.p99;
      }
    }
  }

  return { buckets, startMs: minTs, endMs: maxTs };
}
