import { describe, expect, test } from 'bun:test';
import { analyzeLogs } from '../src/core/analyzer.ts';
import { generateCascadeIncidentSample, generateStressTest50k } from '../src/samples/generator.ts';

describe('root-cause fingerprinting and clustering', () => {
  test('collapses repeated errors with distinct IDs, UUIDs, IPs, and pointers into one cluster', () => {
    const javaContent = [
      '2026-12-19T14:22:01.000+08:00 ERROR 1 --- [app] [exec-1] c.e.OrderService : fail traceId=11111111-1111-4111-8111-111111111111 ip=203.0.113.10 order=101',
      'Caused by: java.sql.SQLTransientConnectionException: HikariPool-1 - timeout 3000ms',
      '\tat com.example.OrderRepo.save(OrderRepo.java:88)',
      '2026-12-19T14:22:02.000+08:00 ERROR 1 --- [app] [exec-2] c.e.OrderService : fail traceId=22222222-2222-4222-8222-222222222222 ip=203.0.113.99 order=202',
      'Caused by: java.sql.SQLTransientConnectionException: HikariPool-1 - timeout 3010ms',
      '\tat com.example.OrderRepo.save(OrderRepo.java:88)',
    ].join('\n');

    const res = analyzeLogs([{ fileName: 'java.log', content: javaContent }]);
    expect(res.totalErrors).toBe(2);
    expect(res.clusterCount).toBe(1);
    expect(res.clusters[0].category).toBe('连接池耗尽');
  });

  test('clusters PostgreSQL slow queries by normalized SQL template', () => {
    const pgContent = [
      "2026-12-19 14:22:01.000 CST [1] a@db LOG:  duration: 812.0 ms  execute <unnamed>: SELECT * FROM orders WHERE user_id = 1001 AND status = 'OPEN'",
      "2026-12-19 14:22:02.000 CST [2] a@db LOG:  duration: 945.0 ms  execute <unnamed>: SELECT * FROM orders WHERE user_id = 9999 AND status = 'PAID'",
    ].join('\n');

    const res = analyzeLogs([{ fileName: 'pg.log', content: pgContent }], { slowThresholdMs: 200 });
    expect(res.totalErrors).toBe(2);
    expect(res.clusterCount).toBe(1);
    expect(res.clusters[0].title).toContain('SELECT * FROM orders WHERE user_id = ?');
  });

  test('analyzes 6-source cascade incident sample and detects cross-source correlation', () => {
    const inputs = generateCascadeIncidentSample();
    const res = analyzeLogs(inputs);
    expect(res.files).toHaveLength(6);
    expect(res.totalRawLines).toBeGreaterThan(2500);
    expect(res.clusterCount).toBeGreaterThanOrEqual(8);
    expect(res.clusterCount).toBeLessThan(45);
    expect(res.noiseReductionRatio).toBeGreaterThan(90);
    expect(res.correlations.length).toBeGreaterThanOrEqual(1);
    expect(res.waterfallRows.length).toBeGreaterThan(0);
    expect(res.latencyStats).not.toBeNull();
  });

  test('benchmarks 50,000-line multi-source stress dataset under 3000ms', () => {
    const inputs = generateStressTest50k();
    const res = analyzeLogs(inputs);
    expect(res.totalRawLines).toBeGreaterThanOrEqual(50000);
    expect(res.clusterCount).toBeGreaterThan(0);
    expect(res.noiseReductionRatio).toBeGreaterThan(95);
    expect(res.elapsedMs).toBeLessThan(3000);
  });
});
