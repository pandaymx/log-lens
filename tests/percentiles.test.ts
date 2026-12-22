import { describe, expect, test } from 'bun:test';
import { buildWaterfallRows, computeLatencyStats } from '../src/core/percentiles.ts';
import { createBaseRecord } from '../src/core/parsers/detect.ts';

describe('percentiles and waterfall stats', () => {
  test('computes exact linear-interpolated P50/P95/P99', () => {
    const values = Array.from({ length: 101 }, (_, i) => i); // 0..100
    const stats = computeLatencyStats(values);
    expect(stats).not.toBeNull();
    expect(stats!.min).toBe(0);
    expect(stats!.p50).toBe(50);
    expect(stats!.p90).toBe(90);
    expect(stats!.p95).toBe(95);
    expect(stats!.p99).toBe(99);
    expect(stats!.max).toBe(100);
    expect(stats!.avg).toBe(50);
  });

  test('builds waterfall rows sorted by P99 descending with error rates', () => {
    const records = [
      createBaseRecord({
        id: 1, fileIndex: 0, fileName: 'a.log', lineStart: 1, lineEnd: 1, source: 'nginx',
        method: 'GET', normalizedPath: '/fast', latencyMs: 20, statusCode: 200, isError: false, raw: '',
      }),
      createBaseRecord({
        id: 2, fileIndex: 0, fileName: 'a.log', lineStart: 2, lineEnd: 2, source: 'nginx',
        method: 'POST', normalizedPath: '/slow', latencyMs: 100, statusCode: 200, isError: false, raw: '',
      }),
      createBaseRecord({
        id: 3, fileIndex: 0, fileName: 'a.log', lineStart: 3, lineEnd: 3, source: 'nginx',
        method: 'POST', normalizedPath: '/slow', latencyMs: 5000, statusCode: 504, isError: true, raw: '',
      }),
    ];

    const rows = buildWaterfallRows(records);
    expect(rows).toHaveLength(2);
    expect(rows[0].label).toBe('POST /slow');
    expect(rows[0].errorRate).toBe(50);
    expect(rows[0].stats.p99).toBeGreaterThan(rows[1].stats.p99);
  });
});
