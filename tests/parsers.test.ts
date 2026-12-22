import { describe, expect, test } from 'bun:test';
import { detectSource, parseAllInputs } from '../src/core/parsers/index.ts';

describe('multi-source log parsers', () => {
  test('detects and parses Nginx access + error logs', () => {
    const content = [
      '203.0.113.10 - - [19/Dec/2026:14:22:01 +0800] "POST /api/v1/orders/99881/checkout HTTP/2.0" 504 178 "-" "DemoApp/3.8" rt=10.234 urt="10.230"',
      '2026/12/19 14:22:01 [error] 42#42: *189 upstream timed out (110: Connection timed out) while reading response header from upstream, client: 203.0.113.10, server: api.example.com, request: "POST /api/v1/orders/99881/checkout HTTP/2.0", upstream: "http://198.51.100.22:8080/api/v1/orders/99881/checkout"',
    ].join('\n');

    expect(detectSource('gateway.log', content.split('\n'))).toBe('nginx');
    const { records } = parseAllInputs([{ fileName: 'gateway.log', content }], 200, 2026);
    expect(records).toHaveLength(2);
    expect(records[0].statusCode).toBe(504);
    expect(records[0].latencyMs).toBeCloseTo(10234, 0);
    expect(records[0].upstreamLatencyMs).toBeCloseTo(10230, 0);
    expect(records[0].normalizedPath).toBe('/api/v1/orders/:id/checkout');
    expect(records[0].isError).toBe(true);

    expect(records[1].exceptionType).toContain('upstream timed out');
    expect(records[1].statusCode).toBe(504);
    expect(records[1].normalizedPath).toBe('/api/v1/orders/:id/checkout');
  });

  test('detects and parses Caddy v2 JSON logs', () => {
    const content = JSON.stringify({
      level: 'error',
      ts: 1797661321.5,
      logger: 'http.log.access.edge',
      msg: 'handled request',
      request: { remote_ip: '192.0.2.5', method: 'POST', host: 'edge.example.com', uri: '/chat/v2/conversations/42?foo=bar' },
      status: 502,
      duration: 1.452,
      error: 'reading from upstream: EOF',
    });

    expect(detectSource('caddy.log', [content])).toBe('caddy');
    const { records } = parseAllInputs([{ fileName: 'caddy.log', content }], 200, 2026);
    expect(records).toHaveLength(1);
    expect(records[0].source).toBe('caddy');
    expect(records[0].statusCode).toBe(502);
    expect(records[0].latencyMs).toBeCloseTo(1452, 0);
    expect(records[0].normalizedPath).toBe('/chat/v2/conversations/:id');
    expect(records[0].isError).toBe(true);
  });

  test('detects and parses PostgreSQL multiline errors and slow queries', () => {
    const content = [
      '2026-12-19 14:22:01.123 CST [4182] app_user@shop_prod ERROR:  deadlock detected',
      'DETAIL:  Process 4182 waits for ShareLock on transaction 9001; blocked by process 4190.',
      "STATEMENT:  UPDATE order_items SET status = 'CONFIRMED' WHERE product_id = 5001 AND user_id = 1002",
      "2026-12-19 14:22:02.456 CST [4183] app_user@shop_prod LOG:  duration: 1423.45 ms  execute <unnamed>: SELECT * FROM products WHERE region_code = 'us-east' AND id = 42",
    ].join('\n');

    expect(detectSource('pg.log', content.split('\n'))).toBe('postgres');
    const { records } = parseAllInputs([{ fileName: 'pg.log', content }], 200, 2026);
    expect(records).toHaveLength(2);
    expect(records[0].exceptionType).toBe('PG::DeadlockDetected(40P01)');
    expect(records[0].dbName).toBe('shop_prod');
    expect(records[0].sqlTemplate).toContain('UPDATE order_items SET status = ?');
    expect(records[0].lineStart).toBe(1);
    expect(records[0].lineEnd).toBe(3);

    expect(records[1].latencyMs).toBeCloseTo(1423.45, 1);
    expect(records[1].exceptionType).toBe('PG::SlowQuery');
    expect(records[1].isError).toBe(true);
  });

  test('assembles Java Spring Boot stacktrace and uses deepest Caused by', () => {
    const content = [
      '2026-12-19T14:22:01.123+08:00 ERROR 1 --- [order-service] [http-nio-8080-exec-7] c.e.o.OrderService : checkout failed cost=3012ms',
      'org.springframework.dao.CannotAcquireLockException: fail',
      '\tat com.example.order.OrderService.checkout(OrderService.java:88)',
      'Caused by: java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available',
      '\tat com.zaxxer.hikari.pool.HikariPool.createTimeoutException(HikariPool.java:696)',
      '\tat com.example.order.OrderRepo.acquire(OrderRepo.java:41)',
    ].join('\n');

    expect(detectSource('app.log', content.split('\n'))).toBe('java');
    const { records } = parseAllInputs([{ fileName: 'app.log', content }], 200, 2026);
    expect(records).toHaveLength(1);
    expect(records[0].exceptionType).toBe('java.sql.SQLTransientConnectionException');
    expect(records[0].latencyMs).toBe(3012);
    expect(records[0].stackFrames.length).toBeGreaterThanOrEqual(2);
    expect(records[0].stackFrames[0]).toContain('HikariPool.createTimeoutException');
  });

  test('parses Go Zap JSON, Gin, and multiline panic block', () => {
    const content = [
      JSON.stringify({
        level: 'error',
        ts: '2026-12-19T14:22:01.000Z',
        caller: 'internal/chat/push.go:94',
        msg: 'rpc failed',
        error: 'context deadline exceeded',
        latency: '2.35s',
        status: 504,
      }),
      '[GIN] 2026/12/19 - 14:22:02 | 500 |  1.25s |   10.0.0.12 | POST     "/api/chat/send"',
      'panic: runtime error: invalid memory address or nil pointer dereference',
      'goroutine 42 [running]:',
      'chat-service/internal/chat.(*SessionCache).Lookup(0xc00048a210, 0xc00019b440)',
      '\t/app/internal/chat/session_cache.go:127 +0x44',
    ].join('\n');

    expect(detectSource('chat-service-go.log', content.split('\n'))).toBe('go');
    const { records } = parseAllInputs([{ fileName: 'chat-service-go.log', content }], 200, 2026);
    expect(records).toHaveLength(3);
    expect(records[0].exceptionType).toBe('Go::ContextDeadlineExceeded');
    expect(records[0].latencyMs).toBeCloseTo(2350, 0);
    expect(records[1].statusCode).toBe(500);
    expect(records[1].latencyMs).toBeCloseTo(1250, 0);
    expect(records[2].exceptionType).toBe('Go::NilPointerPanic');
    expect(records[2].level).toBe('FATAL');
    expect(records[2].stackFrames[0]).toContain('session_cache.go:127');
  });

  test('parses Android Logcat crash block, ANR, and OkHttp response', () => {
    const content = [
      '12-19 14:22:01.100  4821  4910 E OkHttp  : <-- 504 https://api.example.com/api/v1/orders/123/checkout (10012ms)',
      '12-19 14:22:02.200  4821  4821 E AndroidRuntime: FATAL EXCEPTION: main',
      '12-19 14:22:02.201  4821  4821 E AndroidRuntime: java.lang.NullPointerException: boom',
      '12-19 14:22:02.202  4821  4821 E AndroidRuntime: \tat com.example.ui.Main.onClick(Main.kt:44)',
      '12-19 14:22:05.000  4821  4821 E ActivityManager: ANR in com.example.app (com.example.app/.MainActivity)',
      '12-19 14:22:05.001  4821  4821 E ActivityManager: Reason: Input dispatching timed out',
    ].join('\n');

    expect(detectSource('adb-logcat.txt', content.split('\n'))).toBe('logcat');
    const { records } = parseAllInputs([{ fileName: 'adb-logcat.txt', content }], 200, 2026);
    expect(records).toHaveLength(3);
    expect(records[0].statusCode).toBe(504);
    expect(records[0].latencyMs).toBe(10012);
    expect(records[1].exceptionType).toBe('java.lang.NullPointerException');
    expect(records[1].level).toBe('FATAL');
    expect(records[2].exceptionType).toBe('Android::ANR');
    expect(records[2].message).toContain('Input dispatching timed out');
  });
});
