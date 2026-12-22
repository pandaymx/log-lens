import type { LogLevel, LogRecord, LogSourceType } from '../types.ts';

export const MAX_RAW_LENGTH = 4096;

const MONTHS: Record<string, number> = {
  Jan: 0,
  Feb: 1,
  Mar: 2,
  Apr: 3,
  May: 4,
  Jun: 5,
  Jul: 6,
  Aug: 7,
  Sep: 8,
  Oct: 9,
  Nov: 10,
  Dec: 11,
};

export function capRaw(text: string): string {
  return text.length > MAX_RAW_LENGTH ? `${text.slice(0, MAX_RAW_LENGTH)}\n…(已截断)` : text;
}

export function normalizeLevel(raw: string | undefined | null): LogLevel {
  if (!raw) return 'UNKNOWN';
  const u = raw.trim().toUpperCase();
  if (u === 'FATAL' || u === 'PANIC' || u === 'EMERG' || u === 'ALERT' || u === 'CRIT' || u === 'F' || u === 'A') {
    return 'FATAL';
  }
  if (u === 'ERROR' || u === 'ERR' || u === 'SEVERE' || u === 'DPANIC' || u === 'E') {
    return 'ERROR';
  }
  if (u === 'WARN' || u === 'WARNING' || u === 'W') {
    return 'WARN';
  }
  if (u === 'INFO' || u === 'NOTICE' || u === 'LOG' || u === 'I') {
    return 'INFO';
  }
  if (u === 'DEBUG' || u === 'FINE' || u === 'D') {
    return 'DEBUG';
  }
  if (u === 'TRACE' || u === 'FINER' || u === 'FINEST' || u === 'V' || u === 'VERBOSE' || u === 'T') {
    return 'TRACE';
  }
  return 'UNKNOWN';
}

export function levelRank(level: LogLevel): number {
  switch (level) {
    case 'FATAL':
      return 6;
    case 'ERROR':
      return 5;
    case 'WARN':
      return 4;
    case 'INFO':
      return 3;
    case 'DEBUG':
      return 2;
    case 'TRACE':
      return 1;
    default:
      return 0;
  }
}

export function normalizeUrlPath(rawPath: string): string {
  if (!rawPath) return '';
  let path = rawPath.trim();
  const qIdx = path.indexOf('?');
  if (qIdx >= 0) path = path.slice(0, qIdx);
  const hIdx = path.indexOf('#');
  if (hIdx >= 0) path = path.slice(0, hIdx);
  if (path.startsWith('http://') || path.startsWith('https://')) {
    try {
      path = new URL(path).pathname;
    } catch {
      // keep raw
    }
  }
  const parts = path.split('/');
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (!seg) continue;
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) {
      parts[i] = ':uuid';
    } else if (/^\d+$/.test(seg)) {
      parts[i] = ':id';
    } else if (/^[0-9a-f]{16,}$/i.test(seg)) {
      parts[i] = ':hex';
    } else if (/^[A-Za-z0-9_-]{24,}$/.test(seg) && /\d/.test(seg)) {
      parts[i] = ':token';
    }
  }
  return parts.join('/') || '/';
}

export function normalizeSql(sql: string): string {
  if (!sql) return '';
  let s = sql.replace(/\s+/g, ' ').trim();
  s = s.replace(/'(?:''|[^'])*'/g, '?');
  s = s.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '?');
  s = s.replace(/\$\d+/g, '?');
  s = s.replace(/\b\d+(?:\.\d+)?\b/g, '?');
  s = s.replace(/\bIN\s*\(\s*\?(?:\s*,\s*\?)*\s*\)/gi, 'IN (...)');
  if (s.length > 220) {
    s = `${s.slice(0, 220)}…`;
  }
  return s;
}

export function parseTimestamp(raw: string, referenceYear = new Date().getFullYear()): number | null {
  if (!raw) return null;
  const s = raw.trim();

  // Numeric epoch (seconds or milliseconds)
  if (/^\d{10}(?:\.\d+)?$/.test(s)) {
    return Math.round(parseFloat(s) * 1000);
  }
  if (/^\d{13}(?:\.\d+)?$/.test(s)) {
    return Math.round(parseFloat(s));
  }

  // Nginx CLF: 19/Dec/2026:14:22:01 +0800
  const clf = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-]\d{4}))?$/.exec(s);
  if (clf) {
    const mon = MONTHS[clf[2]];
    if (mon !== undefined) {
      const tz = clf[7] ? `${clf[7].slice(0, 3)}:${clf[7].slice(3)}` : 'Z';
      const iso = `${clf[3]}-${String(mon + 1).padStart(2, '0')}-${clf[1]}T${clf[4]}:${clf[5]}:${clf[6]}${tz}`;
      const ms = Date.parse(iso);
      return Number.isNaN(ms) ? null : ms;
    }
  }

  // Nginx error: 2026/12/19 14:22:01
  const slash = /^(\d{4})\/(\d{2})\/(\d{2})\s+(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,6}))?$/.exec(s);
  if (slash) {
    const msPart = slash[7] ? slash[7].slice(0, 3).padEnd(3, '0') : '000';
    const ms = Date.parse(`${slash[1]}-${slash[2]}-${slash[3]}T${slash[4]}:${slash[5]}:${slash[6]}.${msPart}`);
    return Number.isNaN(ms) ? null : ms;
  }

  // Logcat without year: 12-19 14:22:01.123
  const md = /^(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,6}))?$/.exec(s);
  if (md) {
    const msPart = md[6] ? md[6].slice(0, 3).padEnd(3, '0') : '000';
    const ms = Date.parse(`${referenceYear}-${md[1]}-${md[2]}T${md[3]}:${md[4]}:${md[5]}.${msPart}`);
    return Number.isNaN(ms) ? null : ms;
  }

  // PostgreSQL: 2026-12-19 14:22:01.123 CST / UTC / +08
  const pg = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?(?:\s*(Z|[+-]\d{2}:?\d{2}|UTC|GMT|CST))?$/.exec(s);
  if (pg) {
    const msPart = pg[7] ? pg[7].slice(0, 3).padEnd(3, '0') : '000';
    let tz = '';
    if (pg[8]) {
      if (pg[8] === 'UTC' || pg[8] === 'GMT' || pg[8] === 'Z') tz = 'Z';
      else if (pg[8] === 'CST') tz = '+08:00';
      else if (/^[+-]\d{2}$/.test(pg[8])) tz = `${pg[8]}:00`;
      else if (/^[+-]\d{4}$/.test(pg[8])) tz = `${pg[8].slice(0, 3)}:${pg[8].slice(3)}`;
      else tz = pg[8];
    }
    const ms = Date.parse(`${pg[1]}-${pg[2]}-${pg[3]}T${pg[4]}:${pg[5]}:${pg[6]}.${msPart}${tz}`);
    return Number.isNaN(ms) ? null : ms;
  }

  const parsed = Date.parse(s);
  return Number.isNaN(parsed) ? null : parsed;
}

export function extractDurationMs(text: string): number | null {
  if (!text) return null;
  const m = /(?:latency|duration|elapsed|cost|took|rt|time)[_a-z]*\s*[:= ]\s*(\d+(?:\.\d+)?)\s*(ns|us|µs|ms|s)\b/i.exec(text);
  if (!m) return null;
  const val = parseFloat(m[1]);
  const unit = m[2].toLowerCase();
  if (Number.isNaN(val)) return null;
  if (unit === 's') return Math.round(val * 1000 * 100) / 100;
  if (unit === 'ms') return Math.round(val * 100) / 100;
  if (unit === 'us' || unit === 'µs') return Math.round((val / 1000) * 100) / 100;
  if (unit === 'ns') return Math.round((val / 1e6) * 100) / 100;
  return null;
}

export function parseGoDurationMs(val: unknown): number | null {
  if (typeof val === 'number' && Number.isFinite(val)) {
    return val;
  }
  if (typeof val !== 'string') return null;
  const s = val.trim();
  if (!s) return null;
  if (/^\d+(?:\.\d+)?$/.test(s)) {
    return parseFloat(s);
  }
  let total = 0;
  let matched = false;
  const re = /(\d+(?:\.\d+)?)(ns|µs|us|ms|s|m|h)/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(s)) !== null) {
    matched = true;
    const n = parseFloat(match[1]);
    const u = match[2];
    if (u === 'h') total += n * 3600_000;
    else if (u === 'm') total += n * 60_000;
    else if (u === 's') total += n * 1000;
    else if (u === 'ms') total += n;
    else if (u === 'us' || u === 'µs') total += n / 1000;
    else if (u === 'ns') total += n / 1e6;
  }
  return matched ? Math.round(total * 100) / 100 : null;
}

export function createBaseRecord(
  partial: Partial<LogRecord> & {
    id: number;
    fileIndex: number;
    fileName: string;
    lineStart: number;
    lineEnd: number;
    source: LogSourceType;
    raw: string;
  },
): LogRecord {
  return {
    timestampMs: null,
    rawTimestamp: '',
    level: 'UNKNOWN',
    statusCode: null,
    latencyMs: null,
    upstreamLatencyMs: null,
    method: '',
    path: '',
    normalizedPath: '',
    sqlTemplate: '',
    dbName: '',
    dbUser: '',
    service: '',
    thread: '',
    pid: '',
    exceptionType: '',
    message: '',
    stackFrames: [],
    isError: false,
    fingerprintId: '',
    ...partial,
    raw: capRaw(partial.raw),
  };
}

export function stripCriPrefix(line: string): { line: string; timestamp?: string } {
  // Containerd / CRI prefix: 2026-12-19T14:22:01.123456789Z stdout F ... (or +08:00)
  const cri = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(?:stdout|stderr)\s+[FP]\s+(.*)$/.exec(line);
  if (cri) {
    return { timestamp: cri[1], line: cri[2] };
  }
  return { line };
}

export function detectSource(fileName: string, lines: string[]): LogSourceType {
  const scores: Record<LogSourceType, number> = {
    nginx: 0,
    caddy: 0,
    postgres: 0,
    java: 0,
    go: 0,
    logcat: 0,
    generic: 0,
  };

  const lower = fileName.toLowerCase();
  if (/caddy/.test(lower)) scores.caddy += 6;
  if (/nginx|access\.log|error\.log/.test(lower)) scores.nginx += 5;
  if (/postgres|postgresql|pg_log|pg\.log|slow.*sql/.test(lower)) scores.postgres += 6;
  if (/logcat|android|adb/.test(lower)) scores.logcat += 6;
  if (/java|spring|jvm|tomcat|catalina|logback/.test(lower)) scores.java += 5;
  if (/\bgo\b|golang|gin|zap|zerolog|grpc|micro/.test(lower)) scores.go += 5;

  let inspected = 0;
  for (let i = 0; i < lines.length && inspected < 50; i++) {
    const raw = lines[i].trim();
    if (!raw) continue;
    inspected++;
    const line = stripCriPrefix(raw).line;

    if (line.startsWith('{') && line.endsWith('}')) {
      if (/"logger"\s*:\s*"http\.log|"request"\s*:\s*\{[^}]*"remote_ip"/.test(line) || (/"ts"\s*:\s*\d/.test(line) && /"duration"\s*:\s*\d/.test(line) && /"status"\s*:\s*\d/.test(line))) {
        scores.caddy += 4;
      } else if (/"request_time"|"upstream_response_time"|"remote_addr"|"http_user_agent"/.test(line)) {
        scores.nginx += 4;
      } else if (/"caller"\s*:|"stacktrace"\s*:|"goroutine"|"zap"/.test(line) || (/"level"\s*:/.test(line) && /"msg"\s*:/.test(line) && (/"ts"\s*:|"time"\s*:/.test(line)))) {
        scores.go += 3;
      } else if (/"logger_name"|"thread_name"|"@timestamp"/.test(line)) {
        scores.java += 3;
      }
      continue;
    }

    // Nginx access or error
    if (/^\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2}\s+\[(?:error|warn|crit|alert|emerg|notice)\]\s+\d+#\d+:/.test(line)) {
      scores.nginx += 5;
    } else if (/^\S+\s+\S+\s+\S+\s+\[\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4}\]\s+"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/.test(line)) {
      scores.nginx += 4;
    }

    // PostgreSQL
    if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+(?:[A-Z]{2,5}|[+-]\d{2,4})\s+\[\d+\]/.test(line)) {
      scores.postgres += 5;
    } else if (/^(?:DETAIL|HINT|CONTEXT|STATEMENT|QUERY):\s+/.test(line) || /duration:\s+\d+(?:\.\d+)?\s+ms\s+(?:execute|statement|parse|bind)/.test(line)) {
      scores.postgres += 3;
    }

    // Logcat
    if (/^(?:\d{4}-)?\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+\d+\s+\d+\s+[VDIWEFA]\s+[^:]+:/.test(line)) {
      scores.logcat += 5;
    } else if (/^[VDIWEFA]\/[^(\s]+\(\s*\d+\):/.test(line) || /FATAL EXCEPTION:|AndroidRuntime:|ANR in\s+/.test(line)) {
      scores.logcat += 4;
    }

    // Java / Spring Boot
    if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?:TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+\d+\s+---\s+\[/.test(line)) {
      scores.java += 5;
    } else if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s+\[[^\]]+\]\s+(?:TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+/.test(line)) {
      scores.java += 4;
    } else if (/^\s*at\s+[\w.$]+\([\w.]+:\d+\)/.test(line) || /^Caused by:\s+[\w.$]+(?:Exception|Error)/.test(line)) {
      scores.java += 3;
    }

    // Go
    if (/^\[GIN\]\s+\d{4}\/\d{2}\/\d{2}\s+-/.test(line)) {
      scores.go += 5;
    } else if (/^goroutine\s+\d+\s+\[/.test(line) || /^panic:\s+/.test(line) || /^fatal error:\s+/.test(line)) {
      scores.go += 4;
    } else if (/\btime=\S+\s+\blevel=\w+\s+\bmsg=/.test(line)) {
      scores.go += 3;
    }
  }

  let best: LogSourceType = 'generic';
  let bestScore = 2;
  for (const key of ['caddy', 'nginx', 'postgres', 'java', 'go', 'logcat'] as LogSourceType[]) {
    if (scores[key] > bestScore) {
      bestScore = scores[key];
      best = key;
    }
  }
  return best;
}

export function splitLinesFast(content: string): string[] {
  const lines: string[] = [];
  let start = 0;
  const len = content.length;
  while (start <= len) {
    const idx = content.indexOf('\n', start);
    if (idx === -1) {
      const tail = start < len ? content.slice(start) : '';
      lines.push(tail.endsWith('\r') ? tail.slice(0, -1) : tail);
      break;
    }
    const end = idx > start && content.charCodeAt(idx - 1) === 13 ? idx - 1 : idx;
    lines.push(content.slice(start, end));
    start = idx + 1;
    if (start === len) break;
  }
  return lines;
}
