import type { LogInput } from '../core/types.ts';

function mulberry32(seed: number): () => number {
  let t = seed >>> 0;
  return () => {
    t += 0x6d2b79f5;
    let r = Math.imul(t ^ (t >>> 15), 1 | t);
    r ^= r + Math.imul(r ^ (r >>> 7), 61 | r);
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296;
  };
}

function pad(n: number, len = 2): string {
  return String(n).padStart(len, '0');
}

function fmtIso(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}+08:00`;
}

function fmtPg(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)} CST`;
}

function fmtNginx(ms: number): string {
  const d = new Date(ms);
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return `${pad(d.getDate())}/${months[d.getMonth()]}/${d.getFullYear()}:${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())} +0800`;
}

function fmtNginxErr(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtLogcat(ms: number): string {
  const d = new Date(ms);
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

function uuid(rng: () => number): string {
  const hex = '0123456789abcdef';
  const seg = (n: number) => {
    let s = '';
    for (let i = 0; i < n; i++) s += hex[Math.floor(rng() * 16)];
    return s;
  };
  return `${seg(8)}-${seg(4)}-4${seg(3)}-a${seg(3)}-${seg(12)}`;
}

// Note: uses fake RFC 5737 / placeholder credentials to demonstrate local redaction safely.
const FAKE_JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMDAyMzQiLCJyb2xlIjoidXNlciIsImV4cCI6MTc5ODAwMDAwMH0.sig_fake_demo_token_88a9';
const FAKE_AK = 'LTAI5tDemoFakeKey9928172635';
const FAKE_DSN_PASS = 'DemoPass#2026!';

/**
 * Generates a coherent 6-source cascading incident dataset (~3,600 lines total):
 * PostgreSQL slow scans & deadlocks -> Java HikariPool exhaustion -> Go chat RPC timeouts & panic
 * -> Nginx/Caddy 502/504/499 spikes -> Android Logcat OkHttp 504, DNS failure & NPE crash.
 */
export function generateCascadeIncidentSample(): LogInput[] {
  const rng = mulberry32(20261219);
  const baseMs = new Date('2026-12-19T14:18:00+08:00').getTime(); // 12-minute window: 14:18 -> 14:30
  const totalSec = 720;
  // Incident spike window: 14:21:30 (210s) -> 14:26:00 (480s)
  const inSpike = (sec: number) => sec >= 210 && sec <= 480;

  const nginxLines: string[] = [];
  const caddyLines: string[] = [];
  const pgLines: string[] = [];
  const javaLines: string[] = [];
  const goLines: string[] = [];
  const logcatLines: string[] = [];

  const endpoints = [
    { method: 'GET', path: (id: number) => `/api/v1/products/${id}`, baseMs: 42 },
    { method: 'POST', path: (id: number) => `/api/v1/orders/${id}/checkout`, baseMs: 85 },
    { method: 'GET', path: (id: number) => `/api/v1/feeds/timeline?cursor=${id}`, baseMs: 38 },
    { method: 'GET', path: (id: number) => `/api/v1/users/${id}/profile`, baseMs: 24 },
    { method: 'POST', path: (id: number) => `/api/v1/tickets/${id}/redeem`, baseMs: 55 },
  ];

  // 1. Nginx access + error logs (~900 lines)
  for (let i = 0; i < 820; i++) {
    const sec = Math.floor((i / 820) * totalSec);
    const ts = baseMs + sec * 1000 + Math.floor(rng() * 999);
    const ep = endpoints[Math.floor(rng() * endpoints.length)];
    const id = 10000 + Math.floor(rng() * 90000);
    const path = ep.path(id);
    const clientIp = `203.0.113.${10 + Math.floor(rng() * 200)}`;
    const spike = inSpike(sec);

    let status = 200;
    let rtSec = (ep.baseMs + rng() * 65) / 1000;
    if (spike) {
      const p = rng();
      if (ep.path(1).includes('checkout') || ep.path(1).includes('products')) {
        if (p < 0.28) {
          status = 504;
          rtSec = 10.0 + rng() * 2.5;
        } else if (p < 0.42) {
          status = 502;
          rtSec = 0.08 + rng() * 0.4;
        } else if (p < 0.52) {
          status = 499;
          rtSec = 4.5 + rng() * 3.0;
        } else {
          rtSec = (ep.baseMs * 6 + rng() * 1400) / 1000;
        }
      } else if (p < 0.08) {
        status = 401;
        rtSec = 0.03 + rng() * 0.05;
      } else if (p < 0.22) {
        rtSec = (ep.baseMs * 3.5 + rng() * 520) / 1000;
      }
    } else if (rng() < 0.025) {
      status = 404;
      rtSec = 0.015 + rng() * 0.03;
    }

    const urt = status === 502 ? '-' : Math.max(0.005, rtSec - 0.004).toFixed(3);
    nginxLines.push(
      `${clientIp} - - [${fmtNginx(ts)}] "${ep.method} ${path} HTTP/2.0" ${status} ${status === 200 ? 1840 : 178} "-" "DemoApp-Android/3.8.2" rt=${rtSec.toFixed(3)} urt="${urt}" host="api.example.com" auth="Bearer ${FAKE_JWT}"`,
    );

    if (status === 504 && i % 3 === 0) {
      nginxLines.push(
        `${fmtNginxErr(ts)} [error] 42#42: *${1000 + i} upstream timed out (110: Connection timed out) while reading response header from upstream, client: ${clientIp}, server: api.example.com, request: "${ep.method} ${path} HTTP/2.0", upstream: "http://198.51.100.22:8080${path}"`,
      );
    } else if (status === 502 && i % 2 === 0) {
      nginxLines.push(
        `${fmtNginxErr(ts)} [error] 42#42: *${2000 + i} connect() failed (111: Connection refused) while connecting to upstream, client: ${clientIp}, server: api.example.com, request: "${ep.method} ${path} HTTP/2.0", upstream: "http://198.51.100.23:8081${path}"`,
      );
    }
  }

  // 2. Caddy v2 JSON logs (~320 lines)
  for (let i = 0; i < 320; i++) {
    const sec = Math.floor((i / 320) * totalSec);
    const ts = baseMs + sec * 1000 + Math.floor(rng() * 999);
    const spike = inSpike(sec);
    const isChat = rng() < 0.65;
    const uri = isChat ? `/chat/v2/conversations/${100 + Math.floor(rng() * 900)}` : `/api/media/upload/${100 + Math.floor(rng() * 900)}`;
    const method = isChat ? 'POST' : 'PUT';
    let status = 200;
    let duration = 0.032 + rng() * 0.07;
    let level = 'info';
    let err: string | undefined;
    if (spike && rng() < 0.24) {
      status = rng() < 0.65 ? 502 : 504;
      duration = status === 504 ? 5.01 + rng() * 1.4 : 0.14 + rng() * 0.35;
      level = 'error';
      err = status === 504 ? 'dial tcp 198.51.100.31:10002: i/o timeout' : 'reading from upstream: EOF';
    }
    caddyLines.push(
      JSON.stringify({
        level,
        ts: ts / 1000,
        logger: 'http.log.access.edge',
        msg: 'handled request',
        request: {
          remote_ip: `192.0.2.${20 + Math.floor(rng() * 150)}`,
          method,
          host: 'edge.example.com',
          uri,
        },
        status,
        duration: Number(duration.toFixed(4)),
        size: status === 200 ? 642 : 0,
        ...(err ? { error: err } : {}),
      }),
    );
  }

  // 3. PostgreSQL slow query & error logs (~500 events, ~700 lines)
  for (let i = 0; i < 480; i++) {
    const sec = Math.floor((i / 480) * totalSec);
    const ts = baseMs + sec * 1000 + Math.floor(rng() * 999);
    const spike = inSpike(sec);
    const pid = 4100 + Math.floor(rng() * 80);
    const uid = 100000 + Math.floor(rng() * 50000);
    const oid = 5000 + Math.floor(rng() * 800);

    if (spike && rng() < 0.22) {
      pgLines.push(
        `${fmtPg(ts)} [${pid}] app_user@shop_prod ERROR:  deadlock detected`,
      );
      pgLines.push(
        `DETAIL:  Process ${pid} waits for ShareLock on transaction ${900000 + i}; blocked by process ${pid + 7}.`,
      );
      pgLines.push(
        `STATEMENT:  UPDATE order_items SET status = 'CONFIRMED', phone = '13800138${pad(i % 100)}' WHERE product_id = ${oid} AND user_id = ${uid}`,
      );
    } else if (spike && rng() < 0.45) {
      const dur = 680 + rng() * 3800;
      pgLines.push(
        `${fmtPg(ts)} [${pid}] app_user@shop_prod LOG:  duration: ${dur.toFixed(3)} ms  execute <unnamed>: SELECT p.id, p.title, COUNT(o.id) FROM products p LEFT JOIN order_items o ON o.product_id = p.id WHERE p.region_code = 'us-east' AND p.status = 'OPEN' AND p.created_at > '2026-12-19 00:00:00' GROUP BY p.id ORDER BY p.created_at LIMIT 20 OFFSET ${Math.floor(rng() * 200)}`,
      );
    } else if (spike && rng() < 0.14) {
      pgLines.push(
        `${fmtPg(ts)} [${pid}] app_user@shop_prod ERROR:  canceling statement due to lock timeout`,
      );
      pgLines.push(
        `STATEMENT:  UPDATE product_inventory SET remaining = remaining - 1 WHERE product_id = ${oid}`,
      );
    } else {
      const dur = 12 + rng() * (spike ? 260 : 55);
      pgLines.push(
        `${fmtPg(ts)} [${pid}] app_user@shop_prod LOG:  duration: ${dur.toFixed(3)} ms  execute S_${i % 12}: SELECT id, nickname, avatar_url FROM app_users WHERE id = ${uid}`,
      );
    }
  }

  // 4. Java / Spring Boot container logs (~450 events, multiline stacktraces)
  for (let i = 0; i < 420; i++) {
    const sec = Math.floor((i / 420) * totalSec);
    const ts = baseMs + sec * 1000 + Math.floor(rng() * 999);
    const spike = inSpike(sec);
    const trace = uuid(rng);
    const thread = `http-nio-8080-exec-${1 + Math.floor(rng() * 32)}`;

    if (spike && rng() < 0.34) {
      const cost = 3000 + Math.floor(rng() * 2200);
      javaLines.push(
        `${fmtIso(ts)} ERROR 1 --- [order-service] [${thread}] c.e.o.service.CheckoutService            : checkout failed traceId=${trace} phone=13912345678 email=ops@demo.example.com dsn=postgresql://app_user:${FAKE_DSN_PASS}@198.51.100.18:5432/shop_prod cost=${cost}ms`,
      );
      javaLines.push('org.springframework.dao.CannotAcquireLockException: PreparedStatementCallback; SQL [UPDATE order_items SET status=?]');
      javaLines.push('\tat org.springframework.jdbc.support.SQLErrorCodeSQLExceptionTranslator.doTranslate(SQLErrorCodeSQLExceptionTranslator.java:267)');
      javaLines.push('\tat com.example.order.repo.OrderRepository.confirm(OrderRepository.java:142)');
      javaLines.push('\tat com.example.order.service.CheckoutService.checkout(CheckoutService.java:88)');
      javaLines.push('Caused by: java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 3000ms.');
      javaLines.push('\tat com.zaxxer.hikari.pool.HikariPool.createTimeoutException(HikariPool.java:696)');
      javaLines.push('\tat com.example.order.repo.OrderRepository.acquireConn(OrderRepository.java:53)');
      javaLines.push('\tat com.example.order.service.CheckoutService.checkout(CheckoutService.java:84)');
    } else if (spike && rng() < 0.16) {
      javaLines.push(
        `${fmtIso(ts)} ERROR 1 --- [feed-service] [${thread}] c.e.f.cache.FeedCacheClient              : redis read failed traceId=${trace} apiKey=${FAKE_AK} idCard=110101199001011234 cost=512ms`,
      );
      javaLines.push('io.lettuce.core.RedisCommandTimeoutException: Command timed out after 500 millisecond(s)');
      javaLines.push('\tat io.lettuce.core.internal.ExceptionFactory.createTimeoutException(ExceptionFactory.java:59)');
      javaLines.push('\tat com.example.feed.cache.FeedCacheClient.batchGetPosts(FeedCacheClient.java:118)');
      javaLines.push('\tat com.example.feed.service.FeedTimelineService.loadPage(FeedTimelineService.java:74)');
    } else {
      const cost = Math.round(18 + rng() * (spike ? 290 : 75));
      javaLines.push(
        `${fmtIso(ts)}  INFO 1 --- [order-service] [${thread}] c.e.o.web.OrderController                : request completed traceId=${trace} status=200 cost=${cost}ms`,
      );
    }
  }

  // 5. Go container logs (Zap JSON + Gin + panic blocks)
  for (let i = 0; i < 360; i++) {
    const sec = Math.floor((i / 360) * totalSec);
    const ts = baseMs + sec * 1000 + Math.floor(rng() * 999);
    const spike = inSpike(sec);

    if (spike && rng() < 0.25) {
      goLines.push(
        JSON.stringify({
          level: 'error',
          ts: fmtIso(ts),
          caller: 'internal/chat/push.go:94',
          service: 'chat-service',
          msg: 'forward message rpc failed',
          error: 'context deadline exceeded',
          latency: `${(2.0 + rng() * 1.8).toFixed(2)}s`,
          status: 504,
          method: 'POST',
          path: `/chat/v2/conversations/${1000 + Math.floor(rng() * 500)}/send`,
          reqId: uuid(rng),
        }),
      );
    } else if (spike && i % 47 === 0) {
      goLines.push(
        `${fmtIso(ts)} stdout F panic: runtime error: invalid memory address or nil pointer dereference`,
      );
      goLines.push('goroutine 1482 [running]:');
      goLines.push('chat-service/internal/chat.(*SessionCache).Lookup(0xc00048a210, 0xc00019b440)');
      goLines.push('\t/app/internal/chat/session_cache.go:127 +0x44');
      goLines.push('chat-service/internal/handler.SendMessageHandler(0xc000512000)');
      goLines.push('\t/app/internal/handler/message.go:83 +0x19c');
      goLines.push('');
    } else {
      const latMs = 10 + rng() * (spike ? 240 : 40);
      goLines.push(
        JSON.stringify({
          level: 'info',
          ts: fmtIso(ts),
          caller: 'internal/handler/message.go:64',
          service: 'chat-service',
          msg: 'message dispatched',
          latency: `${latMs.toFixed(1)}ms`,
          status: 200,
          method: 'POST',
          path: `/chat/v2/conversations/${1000 + Math.floor(rng() * 500)}/send`,
        }),
      );
    }
  }

  // 6. Android Logcat (threadtime + OkHttp + DNS + Kotlin NPE crash)
  for (let i = 0; i < 340; i++) {
    const sec = Math.floor((i / 340) * totalSec);
    const ts = baseMs + sec * 1000 + Math.floor(rng() * 999);
    const spike = inSpike(sec);

    if (spike && rng() < 0.24) {
      const ms = Math.round(9800 + rng() * 2200);
      logcatLines.push(
        `${fmtLogcat(ts)}  4821  4910 E OkHttp  : <-- 504 https://api.example.com/api/v1/orders/${10000 + i}/checkout (${ms}ms)`,
      );
    } else if (spike && i % 39 === 0) {
      logcatLines.push(
        `${fmtLogcat(ts)}  4821  4821 E AndroidRuntime: FATAL EXCEPTION: main`,
      );
      logcatLines.push(
        `${fmtLogcat(ts)}  4821  4821 E AndroidRuntime: Process: com.example.app, PID: 4821`,
      );
      logcatLines.push(
        `${fmtLogcat(ts)}  4821  4821 E AndroidRuntime: java.lang.NullPointerException: Attempt to invoke virtual method 'java.lang.String com.example.model.OrderInfo.getStatus()' on a null object reference`,
      );
      logcatLines.push(
        `${fmtLogcat(ts)}  4821  4821 E AndroidRuntime: \tat com.example.ui.checkout.CheckoutConfirmFragment.renderResult(CheckoutConfirmFragment.kt:164)`,
      );
      logcatLines.push(
        `${fmtLogcat(ts)}  4821  4821 E AndroidRuntime: \tat com.example.ui.checkout.CheckoutViewModel$submit$1.invokeSuspend(CheckoutViewModel.kt:92)`,
      );
    } else if (rng() < 0.06) {
      logcatLines.push(
        `${fmtLogcat(ts)}  4821  4912 E KtorClient: io.ktor.util.network.UnresolvedAddressException: api.example.com`,
      );
    } else {
      const ms = Math.round(45 + rng() * (spike ? 620 : 120));
      logcatLines.push(
        `${fmtLogcat(ts)}  4821  4910 I OkHttp  : <-- 200 https://api.example.com/api/v1/products/${10000 + (i % 50)} (${ms}ms)`,
      );
    }
  }

  return [
    { fileName: 'nginx-edge-access-error.log', content: nginxLines.join('\n'), sourceHint: 'nginx' },
    { fileName: 'caddy-chat-edge.json.log', content: caddyLines.join('\n'), sourceHint: 'caddy' },
    { fileName: 'postgresql-prod-slow.log', content: pgLines.join('\n'), sourceHint: 'postgres' },
    { fileName: 'order-service-java.log', content: javaLines.join('\n'), sourceHint: 'java' },
    { fileName: 'chat-service-go.log', content: goLines.join('\n'), sourceHint: 'go' },
    { fileName: 'android-logcat-threadtime.txt', content: logcatLines.join('\n'), sourceHint: 'logcat' },
  ];
}

/**
 * Generates ~50,000 lines across Nginx, PostgreSQL, Java, and Go for local stress benchmarking.
 */
export function generateStressTest50k(): LogInput[] {
  const rng = mulberry32(99887766);
  const baseMs = new Date('2026-12-19T10:00:00+08:00').getTime();
  const nginx: string[] = [];
  const pg: string[] = [];
  const java: string[] = [];
  const go: string[] = [];

  for (let i = 0; i < 20000; i++) {
    const ts = baseMs + Math.floor(i * 45);
    const id = i % 1000;
    const isErr = i % 17 === 0;
    const status = isErr ? (i % 34 === 0 ? 504 : 502) : 200;
    const rt = isErr ? (2.5 + rng() * 5).toFixed(3) : (0.02 + rng() * 0.14).toFixed(3);
    nginx.push(
      `203.0.113.${(i % 200) + 1} - - [${fmtNginx(ts)}] "GET /api/v1/products/${id} HTTP/2.0" ${status} 1024 "-" "DemoApp/3.8" rt=${rt} urt="${rt}"`,
    );
  }

  for (let i = 0; i < 10000; i++) {
    const ts = baseMs + Math.floor(i * 90);
    const dur = i % 23 === 0 ? (450 + rng() * 2000).toFixed(2) : (8 + rng() * 45).toFixed(2);
    if (i % 97 === 0) {
      pg.push(`${fmtPg(ts)} [4120] app_user@shop_prod ERROR:  deadlock detected`);
    } else {
      pg.push(
        `${fmtPg(ts)} [4120] app_user@shop_prod LOG:  duration: ${dur} ms  execute <unnamed>: SELECT id, title FROM products WHERE region_code = 'us-east' AND id = ${i % 5000}`,
      );
    }
  }

  for (let i = 0; i < 10000; i++) {
    const ts = baseMs + Math.floor(i * 90);
    if (i % 41 === 0) {
      java.push(
        `${fmtIso(ts)} ERROR 1 --- [order-service] [http-nio-exec-${i % 16}] c.e.o.OrderService : failed order=${i}`,
      );
      java.push('Caused by: java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 3000ms.');
      java.push('\tat com.example.order.repo.OrderRepo.save(OrderRepo.java:88)');
    } else {
      java.push(
        `${fmtIso(ts)}  INFO 1 --- [order-service] [http-nio-exec-${i % 16}] c.e.o.OrderService : handled order=${i} cost=${Math.round(15 + rng() * 60)}ms`,
      );
    }
  }

  for (let i = 0; i < 10000; i++) {
    const ts = baseMs + Math.floor(i * 90);
    const isErr = i % 37 === 0;
    go.push(
      `{"level":"${isErr ? 'error' : 'info'}","ts":"${fmtIso(ts)}","caller":"chat/send.go:42","service":"chat-service","msg":"send","latency":"${(isErr ? 1800 : 25).toFixed(1)}ms","status":${isErr ? 504 : 200},"method":"POST","path":"/chat/send/${i % 100}"${isErr ? ',"error":"context deadline exceeded"' : ''}}`,
    );
  }

  return [
    { fileName: 'stress-nginx-20k.log', content: nginx.join('\n'), sourceHint: 'nginx' },
    { fileName: 'stress-postgres-10k.log', content: pg.join('\n'), sourceHint: 'postgres' },
    { fileName: 'stress-java-10k.log', content: java.join('\n'), sourceHint: 'java' },
    { fileName: 'stress-go-10k.log', content: go.join('\n'), sourceHint: 'go' },
  ];
}

export type SamplePresetId =
  | 'cascade'
  | 'stress50k'
  | 'nginx'
  | 'postgres'
  | 'java'
  | 'go'
  | 'logcat';

export function getPresetSample(id: SamplePresetId): LogInput[] {
  if (id === 'cascade') return generateCascadeIncidentSample();
  if (id === 'stress50k') return generateStressTest50k();
  const all = generateCascadeIncidentSample();
  if (id === 'nginx') return [all[0], all[1]];
  if (id === 'postgres') return [all[2]];
  if (id === 'java') return [all[3]];
  if (id === 'go') return [all[4]];
  if (id === 'logcat') return [all[5]];
  return all;
}
