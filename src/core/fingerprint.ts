import { computeLatencyStats } from './percentiles.ts';
import type {
  CorrelationInsight,
  LogLevel,
  LogRecord,
  LogSourceType,
  RootCauseCluster,
  TimelineBucket,
} from './types.ts';
import { SOURCE_META } from './types.ts';

function levelSeverity(level: LogLevel): number {
  switch (level) {
    case 'FATAL':
      return 6;
    case 'ERROR':
      return 5;
    case 'WARN':
      return 3;
    case 'INFO':
      return 1;
    default:
      return 0;
  }
}

export function hashFingerprint(input: string): string {
  // Dual 32-bit FNV-1a for low collision & deterministic offline IDs
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= c ^ (i & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  const combined = ((h1 ^ h2) >>> 0).toString(16).toUpperCase().padStart(8, '0');
  return `FP-${combined}`;
}

export function canonicalizeMessage(text: string): string {
  if (!text) return '';
  let s = text;
  // Preserve SQLSTATE codes like 40P01, 53300, 55P03
  s = s.replace(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g, '<TS>');
  s = s.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<UUID>');
  s = s.replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, '<IP>');
  s = s.replace(/\b0x[0-9a-f]+\b/gi, '<HEX>');
  s = s.replace(/\b(?:traceId|spanId|requestId|reqId|pid|tid|goroutine)\s*[:= ]\s*[A-Za-z0-9_-]+/gi, (m) => {
    const k = m.split(/[:= ]/)[0];
    return `${k}=<ID>`;
  });
  s = s.replace(/\b[0-9a-f]{16,}\b/gi, '<HEX>');
  s = s.replace(/\b\d+(?:\.\d+)?(?:ns|us|µs|ms|s)\b/gi, '<DUR>');
  s = s.replace(/'[^']{1,80}'/g, "'<STR>'");
  // Keep 3-digit HTTP codes and SQLSTATE, mask standalone numbers >= 2 digits or floats
  s = s.replace(/\b\d+\.\d+\b/g, '<NUM>');
  s = s.replace(/(?<!HTTP\s)\b(?!(?:200|201|204|301|302|400|401|403|404|408|409|422|429|499|500|502|503|504)\b)\d{2,}\b/g, '<NUM>');
  s = s.replace(/\s+/g, ' ').trim();
  return s.slice(0, 180);
}

const JDK_FRAMEWORK_PREFIX =
  /^(?:java\.|javax\.|jdk\.|sun\.|org\.springframework\.|org\.apache\.catalina\.|org\.apache\.coyote\.|org\.apache\.tomcat\.|io\.netty\.|reactor\.|kotlin\.coroutines\.|androidx\.|android\.view\.|android\.os\.|android\.app\.|runtime\.|net\/http\.|sync\.)/;

function selectTopFrames(frames: string[], limit = 3): string[] {
  if (frames.length === 0) return [];
  const appFrames: string[] = [];
  for (const raw of frames) {
    const cleaned = raw
      .replace(/\([^)]*:\d+\)/, '')
      .replace(/:\d+$/, '')
      .trim();
    if (!cleaned) continue;
    if (!JDK_FRAMEWORK_PREFIX.test(cleaned)) {
      appFrames.push(cleaned);
      if (appFrames.length >= limit) break;
    }
  }
  if (appFrames.length > 0) return appFrames;
  return frames.slice(0, limit).map((f) => f.replace(/:\d+$/, '').trim());
}

export function getDiagnosticHint(record: LogRecord, signature: string): { hint: string; category: string } {
  const hay = `${record.exceptionType} ${record.message} ${signature}`.toLowerCase();

  if (/hikaripool|connection is not available|sqltransientconnectionexception|acquire connection/.test(hay)) {
    return {
      category: '连接池耗尽',
      hint: '数据库连接池（HikariCP）等待超时：优先检查同期 PostgreSQL 慢查询、长事务或锁阻塞，核查 maximumPoolSize 与 connectionTimeout 及未释放事务。',
    };
  }
  if (/deadlock detected|40p01/.test(hay)) {
    return {
      category: '数据库死锁',
      hint: 'PostgreSQL 检测到事务死锁（40P01）：对比 STATEMENT 中的行锁顺序，确保多表/多行更新按主键升序加锁，并缩短事务持锁时长。',
    };
  }
  if (/lock timeout|55p03|could not obtain lock/.test(hay)) {
    return {
      category: '数据库锁等待',
      hint: 'SQL 获取锁超时（55P03）：排查长事务、DDL 锁表或热点行更新竞争，可结合 pg_stat_activity 检查阻塞树。',
    };
  }
  if (/statement timeout|57014|pg::slowquery/.test(hay)) {
    return {
      category: '慢查询',
      hint: 'SQL 执行耗时偏高或触发 statement_timeout：使用 EXPLAIN (ANALYZE, BUFFERS) 检查是否存在全表扫描（Seq Scan）、缺失复合索引或参数膨胀。',
    };
  }
  if (/too many clients|53300|remaining connection slots/.test(hay)) {
    return {
      category: '连接数上限',
      hint: 'PostgreSQL 连接槽位耗尽（53300）：检查实例总副本数 × HikariPool 上限是否超过 max_connections，建议收敛连接池或引入 PgBouncer。',
    };
  }
  if (/unique constraint|23505|duplicate key/.test(hay)) {
    return {
      category: '唯一约束冲突',
      hint: '写入触发唯一索引冲突（23505）：检查幂等键/重试逻辑，确认并发写入是否采用 ON CONFLICT DO NOTHING/UPDATE。',
    };
  }
  if (/upstream timed out|http 504|504/.test(hay)) {
    return {
      category: '网关超时(504)',
      hint: 'Nginx/Caddy 等待上游响应超时（504）：下游业务容器响应过慢或阻塞在数据库/RPC，对照同期 Java/Go/PG 异常窗口排查级联源头。',
    };
  }
  if (/connection refused|upstream prematurely closed|no live upstreams|http 502|502/.test(hay)) {
    return {
      category: '上游断开(502)',
      hint: '上游服务连接被拒绝或异常断开（502）：检查下游容器是否发生 OOM 重启、Panic 崩溃或健康探针摘流。',
    };
  }
  if (/499|clientclosed499/.test(hay)) {
    return {
      category: '客户端主动断开(499)',
      hint: '客户端在服务端返回前主动取消连接（499）：通常伴随服务端 P95/P99 延迟飙升，移动端超时先于网关超时触发。',
    };
  }
  if (/context deadline exceeded/.test(hay)) {
    return {
      category: 'Go 上下文超时',
      hint: 'Go Context 超时：核查下游 RPC/DB/Redis 响应延迟与超时预算传递是否合理，避免重试风暴放大尾延迟。',
    };
  }
  if (/nil pointer dereference|nilpointerpanic/.test(hay)) {
    return {
      category: '空指针崩溃',
      hint: 'Go 空指针解引用 Panic：检查栈顶业务函数对返回对象/配置/错误分支的判空，并确保中间件 recover 记录完整上下文。',
    };
  }
  if (/concurrent map/.test(hay)) {
    return {
      category: '并发写冲突',
      hint: 'Go 并发读写 map Panic：对共享 map 加 sync.RWMutex 或改用 sync.Map，并在 CI 中开启 go test -race。',
    };
  }
  if (/outofmemoryerror|java heap space|gc overhead|oom/.test(hay)) {
    return {
      category: '内存溢出(OOM)',
      hint: 'JVM/进程堆内存不足：排查大集合全量查询、未分页导出或缓存泄漏，对比容器 memory limit 与 -Xmx 比例。',
    };
  }
  if (/redis.*timeout|lettuce|redisson|command timed out/.test(hay)) {
    return {
      category: '缓存超时',
      hint: 'Redis 命令超时：检查大 Key、慢命令（KEYS/SMEMBERS）、CPU 飙高或网络丢包抖动。',
    };
  }
  if (/unresolvedaddressexception|unknownhostexception/.test(hay)) {
    return {
      category: '弱网/DNS解析失败',
      hint: '移动端 DNS/域名解析失败：通常源于用户弱网、飞行模式或切网瞬间，建议在客户端区分离线态提示与可重试队列。',
    };
  }
  if (/android::anr|anr in/.test(hay)) {
    return {
      category: 'Android ANR',
      hint: '主线程阻塞触发 ANR：排查主线程 IO、数据库读写、大 JSON 解析或同步锁等待，将耗时任务迁至 Dispatchers.IO。',
    };
  }
  if (/nullpointerexception|kotlinnullpointerexception/.test(hay)) {
    return {
      category: '空指针异常',
      hint: '空指针异常（NPE）：根据堆栈最深业务帧核对可空字段、外部响应反序列化及非空断言（!!）使用。',
    };
  }
  if (/http 401|unauthorized|jwt.*expired|token/.test(hay)) {
    return {
      category: '鉴权失败(401)',
      hint: '鉴权/令牌异常：核查 Token 过期策略、客户端刷新并发竞态以及时钟偏移。',
    };
  }
  if (/http 429|limit_req|too many requests/.test(hay)) {
    return {
      category: '触发限流(429)',
      hint: '请求命中限流策略：检查客户端异常重试循环或突发流量，必要时引入指数退避与抖动。',
    };
  }
  if (record.statusCode !== null && record.statusCode >= 500) {
    return {
      category: '服务端错误(5xx)',
      hint: '服务端 5xx 错误：按相同时间窗口关联下游微服务与数据库错误堆栈定位根因。',
    };
  }
  if (record.statusCode !== null && record.statusCode >= 400) {
    return {
      category: '客户端错误(4xx)',
      hint: '客户端 4xx 错误：核查路由变更、请求参数契约或权限校验逻辑。',
    };
  }
  return {
    category: '通用异常',
    hint: '建议结合代表日志上下文、发生时间分布及同窗口关联服务进一步排查。',
  };
}

export function computeFingerprint(record: LogRecord): {
  id: string;
  signature: string;
  title: string;
  category: string;
  topFrames: string[];
} {
  const topFrames = selectTopFrames(record.stackFrames, 3);
  let signature = '';
  let title = '';

  if (record.source === 'postgres') {
    if (record.exceptionType === 'PG::SlowQuery' && record.sqlTemplate) {
      signature = `postgres|slow|${record.sqlTemplate}`;
      title = `慢 SQL：${record.sqlTemplate.slice(0, 72)}`;
    } else {
      const exc = record.exceptionType || 'PG::Error';
      const msgNorm = canonicalizeMessage(record.message.split('| DETAIL:')[0]);
      signature = `postgres|${exc}|${msgNorm}`;
      title = `${exc} · ${msgNorm.slice(0, 68)}`;
    }
  } else if (record.source === 'nginx' || record.source === 'caddy') {
    if (record.statusCode !== null && record.statusCode >= 400) {
      const ep = `${record.method || 'REQ'} ${record.normalizedPath || '/'}`;
      const exc = record.exceptionType || `HTTP ${record.statusCode}`;
      signature = `${record.source}|${record.statusCode}|${ep}`;
      title = `${exc} ${ep}`;
    } else if (record.exceptionType === 'SlowRequest' && record.normalizedPath) {
      const ep = `${record.method || 'REQ'} ${record.normalizedPath}`;
      signature = `${record.source}|slow|${ep}`;
      title = `慢请求 ${ep}`;
    } else {
      const exc = record.exceptionType || 'GatewayError';
      const ep = record.normalizedPath ? `${record.method} ${record.normalizedPath}`.trim() : '';
      const msgNorm = canonicalizeMessage(record.message.split(', client:')[0]);
      signature = `${record.source}|${exc}|${ep || msgNorm}`;
      title = ep ? `${exc} · ${ep}` : `${exc} · ${msgNorm.slice(0, 64)}`;
    }
  } else if (record.source === 'java' || record.source === 'logcat') {
    const exc = record.exceptionType || record.level;
    if (topFrames.length > 0) {
      signature = `${record.source}|${exc}|${topFrames.join('>')}`;
      const shortExc = exc.split('.').pop() || exc;
      const shortFrame = topFrames[0].split('.').slice(-2).join('.');
      title = `${shortExc} @ ${shortFrame}`;
    } else if (record.statusCode !== null && record.statusCode >= 400) {
      signature = `${record.source}|http|${record.statusCode}|${record.normalizedPath}`;
      title = `HTTP ${record.statusCode} ${record.normalizedPath}`;
    } else if (record.exceptionType === 'SlowRequest' && record.normalizedPath) {
      signature = `${record.source}|slow|${record.normalizedPath}`;
      title = `慢请求 ${record.normalizedPath}`;
    } else {
      const msgNorm = canonicalizeMessage(record.message);
      signature = `${record.source}|${exc}|${msgNorm}`;
      const shortExc = exc.split('.').pop() || exc;
      title = `${shortExc} · ${msgNorm.slice(0, 64)}`;
    }
  } else if (record.source === 'go') {
    const exc = record.exceptionType || record.level;
    if (topFrames.length > 0 && exc.includes('Panic')) {
      signature = `go|${exc}|${topFrames.join('>')}`;
      title = `${exc} @ ${topFrames[0].slice(0, 60)}`;
    } else if (record.statusCode !== null && record.statusCode >= 400 && record.normalizedPath) {
      signature = `go|${record.statusCode}|${record.method} ${record.normalizedPath}`;
      title = `HTTP ${record.statusCode} ${record.method} ${record.normalizedPath}`.trim();
    } else {
      const msgNorm = canonicalizeMessage(record.message);
      signature = `go|${exc}|${msgNorm}`;
      title = `${exc} · ${msgNorm.slice(0, 64)}`;
    }
  } else {
    const msgNorm = canonicalizeMessage(record.message);
    signature = `${record.source}|${record.level}|${msgNorm}`;
    title = `${record.level} · ${msgNorm.slice(0, 68)}`;
  }

  const { category } = getDiagnosticHint(record, signature);
  const id = hashFingerprint(signature);
  return { id, signature, title, category, topFrames };
}

export function clusterErrors(
  records: LogRecord[],
  timelineBuckets: TimelineBucket[],
  includeInfoWarnings = false,
): { clusters: RootCauseCluster[]; totalErrors: number } {
  const map = new Map<
    string,
    {
      id: string;
      signature: string;
      title: string;
      category: string;
      topFrames: string[];
      sources: Set<LogSourceType>;
      primarySource: LogSourceType;
      level: LogLevel;
      exceptionType: string;
      count: number;
      firstSeenMs: number | null;
      lastSeenMs: number | null;
      statusCodes: Record<string, number>;
      latencies: number[];
      sampleIds: number[];
      slowestId: number | null;
      slowestLatency: number;
      sampleMessage: string;
      diagnosticHint: string;
      bucketCounts: number[];
    }
  >();

  const sparkLen = Math.min(24, Math.max(1, timelineBuckets.length));
  const minTs = timelineBuckets.length > 0 ? timelineBuckets[0].startMs : null;
  const maxTs = timelineBuckets.length > 0 ? timelineBuckets[timelineBuckets.length - 1].endMs : null;
  const span = minTs !== null && maxTs !== null && maxTs > minTs ? maxTs - minTs : 1;

  let totalErrors = 0;

  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    const shouldCluster = r.isError || (includeInfoWarnings && r.level === 'WARN');
    if (!shouldCluster) continue;
    totalErrors++;

    const fp = computeFingerprint(r);
    r.fingerprintId = fp.id;

    let entry = map.get(fp.id);
    if (!entry) {
      const { hint } = getDiagnosticHint(r, fp.signature);
      entry = {
        id: fp.id,
        signature: fp.signature,
        title: fp.title,
        category: fp.category,
        topFrames: fp.topFrames,
        sources: new Set([r.source]),
        primarySource: r.source,
        level: r.level,
        exceptionType: r.exceptionType || r.level,
        count: 0,
        firstSeenMs: r.timestampMs,
        lastSeenMs: r.timestampMs,
        statusCodes: {},
        latencies: [],
        sampleIds: [r.id],
        slowestId: r.latencyMs !== null ? r.id : null,
        slowestLatency: r.latencyMs ?? -1,
        sampleMessage: r.message,
        diagnosticHint: hint,
        bucketCounts: new Array(sparkLen).fill(0),
      };
      map.set(fp.id, entry);
    } else {
      entry.sources.add(r.source);
      if (levelSeverity(r.level) > levelSeverity(entry.level)) entry.level = r.level;
      if (entry.topFrames.length === 0 && fp.topFrames.length > 0) entry.topFrames = fp.topFrames;
      if (r.timestampMs !== null) {
        if (entry.firstSeenMs === null || r.timestampMs < entry.firstSeenMs) entry.firstSeenMs = r.timestampMs;
        if (entry.lastSeenMs === null || r.timestampMs > entry.lastSeenMs) entry.lastSeenMs = r.timestampMs;
      }
      if (entry.sampleIds.length < 6) {
        entry.sampleIds.push(r.id);
      }
      if (r.latencyMs !== null && r.latencyMs > entry.slowestLatency) {
        entry.slowestLatency = r.latencyMs;
        entry.slowestId = r.id;
      }
    }

    entry.count++;
    if (r.statusCode !== null) {
      const key = String(r.statusCode);
      entry.statusCodes[key] = (entry.statusCodes[key] ?? 0) + 1;
    }
    if (r.latencyMs !== null && r.latencyMs >= 0) {
      entry.latencies.push(r.latencyMs);
    }
    if (r.timestampMs !== null && minTs !== null) {
      let bIdx = Math.floor(((r.timestampMs - minTs) / span) * sparkLen);
      if (bIdx < 0) bIdx = 0;
      if (bIdx >= sparkLen) bIdx = sparkLen - 1;
      entry.bucketCounts[bIdx]++;
    }
  }

  const clusters: RootCauseCluster[] = [];
  for (const e of map.values()) {
    if (e.slowestId !== null && !e.sampleIds.includes(e.slowestId)) {
      e.sampleIds.unshift(e.slowestId);
    }
    const latencyStats = e.latencies.length > 0 ? computeLatencyStats(e.latencies) : null;
    const errorShare = totalErrors > 0 ? Math.round((e.count / totalErrors) * 1000) / 10 : 0;
    const sevWeight = levelSeverity(e.level);
    const latBoost = latencyStats ? Math.min(20, latencyStats.p99 / 500) : 0;
    const severityScore = Math.round(sevWeight * 12 + Math.log10(e.count + 1) * 28 + latBoost);

    clusters.push({
      id: e.id,
      signature: e.signature,
      title: e.title,
      source: e.primarySource,
      sources: Array.from(e.sources),
      level: e.level,
      exceptionType: e.exceptionType,
      count: e.count,
      errorShare,
      firstSeenMs: e.firstSeenMs,
      lastSeenMs: e.lastSeenMs,
      severityScore,
      statusCodes: e.statusCodes,
      latencyStats,
      sparkline: e.bucketCounts,
      topFrames: e.topFrames,
      sampleMessage: e.sampleMessage,
      sampleIds: e.sampleIds.slice(0, 8),
      diagnosticHint: e.diagnosticHint,
      category: e.category,
    });
  }

  clusters.sort((a, b) => b.severityScore - a.severityScore || b.count - a.count);
  return { clusters, totalErrors };
}

function fmtClock(ms: number): string {
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

export function detectCorrelations(timelineBuckets: TimelineBucket[]): CorrelationInsight[] {
  if (timelineBuckets.length < 3) return [];
  const totalErrors = timelineBuckets.reduce((acc, b) => acc + b.errors, 0);
  if (totalErrors < 4) return [];
  const avgErr = totalErrors / timelineBuckets.length;
  const threshold = Math.max(3, avgErr * 1.4);

  const insights: CorrelationInsight[] = [];
  let i = 0;
  while (i < timelineBuckets.length) {
    const b = timelineBuckets[i];
    const activeSources = (Object.entries(b.errorsBySource) as Array<[LogSourceType, number]>)
      .filter(([, count]) => count >= 2)
      .map(([src]) => src);
    if (b.errors >= threshold && activeSources.length >= 2) {
      const startIdx = i;
      const mergedCounts: Partial<Record<LogSourceType, number>> = {};
      let sumErrors = 0;
      while (i < timelineBuckets.length && timelineBuckets[i].errors >= threshold * 0.75) {
        const cur = timelineBuckets[i];
        sumErrors += cur.errors;
        for (const [src, cnt] of Object.entries(cur.errorsBySource) as Array<[LogSourceType, number]>) {
          mergedCounts[src] = (mergedCounts[src] ?? 0) + cnt;
        }
        i++;
      }
      const srcs = (Object.entries(mergedCounts) as Array<[LogSourceType, number]>)
        .filter(([, cnt]) => cnt >= 2)
        .sort((a, b2) => b2[1] - a[1])
        .map(([src]) => src);
      if (srcs.length >= 2) {
        const winStart = timelineBuckets[startIdx].startMs;
        const winEnd = timelineBuckets[i - 1].endMs;
        const names = srcs.map((s) => SOURCE_META[s].label).join('、');
        const hasDb = srcs.includes('postgres');
        const hasApp = srcs.includes('java') || srcs.includes('go');
        const hasEdge = srcs.includes('nginx') || srcs.includes('caddy');
        const detail =
          hasDb && hasApp && hasEdge
            ? `典型全链路级联特征：数据库异常与后端应用/网关报错在同一时间窗内重叠爆发（共 ${sumErrors} 条），建议优先从 PostgreSQL 慢查询/锁阻塞向上游回溯。`
            : hasApp && hasEdge
              ? `上游网关与应用层同步出现错误尖峰（共 ${sumErrors} 条），高度疑似后端服务超时/崩溃引发 502/504 级联放大。`
              : `多个日志源（${names}）在同一时间窗出现并发异常尖峰（共 ${sumErrors} 条），建议横向核对共享依赖与发布变更。`;

        insights.push({
          id: `COR-${insights.length + 1}`,
          windowStartMs: winStart,
          windowEndMs: winEnd,
          sources: srcs,
          totalErrors: sumErrors,
          sourceErrors: mergedCounts,
          headline: `${fmtClock(winStart)} – ${fmtClock(winEnd)}：${names} 同步异常尖峰（${sumErrors} 条）`,
          detail,
        });
      }
    } else {
      i++;
    }
  }

  insights.sort((a, b) => b.totalErrors - a.totalErrors);
  return insights.slice(0, 4);
}
