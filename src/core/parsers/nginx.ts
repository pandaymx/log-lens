import type { LogRecord } from '../types.ts';
import {
  createBaseRecord,
  normalizeLevel,
  normalizeUrlPath,
  parseTimestamp,
  stripCriPrefix,
} from './detect.ts';

// Nginx error log:
// 2026/12/19 14:22:01 [error] 42#42: *189 upstream timed out (110: Connection timed out) while reading response header from upstream, client: 10.0.0.5, server: api.example.com, request: "POST /api/v1/orders HTTP/1.1", upstream: "http://10.0.0.12:8080/api/v1/orders"
const NGINX_ERR_RE =
  /^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+(\d+#\d+):\s*(?:\*(\d+)\s+)?(.+)$/;

// Nginx combined / extended access log:
// 1.2.3.4 - - [19/Dec/2026:14:22:01 +0800] "GET /api/v1/users/123 HTTP/1.1" 504 160 "-" "okhttp/4.12" rt=30.002 urt="30.001"
const NGINX_ACCESS_RE =
  /^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+HTTP\/[\d.]+)?"\s+(\d{3})\s+(\d+|-)(.*)$/;

function parseSecondsToMs(raw: string | undefined): number | null {
  if (!raw) return null;
  const cleaned = raw.replace(/"/g, '').trim();
  if (!cleaned || cleaned === '-') return null;
  // Nginx upstream_response_time can be comma-separated on retries e.g. "0.501, 2.003"
  if (cleaned.includes(',')) {
    const parts = cleaned.split(',');
    let sum = 0;
    let valid = false;
    for (const p of parts) {
      const n = parseFloat(p.trim());
      if (!Number.isNaN(n)) {
        sum += n;
        valid = true;
      }
    }
    return valid ? Math.round(sum * 1000 * 100) / 100 : null;
  }
  const n = parseFloat(cleaned);
  return Number.isNaN(n) ? null : Math.round(n * 1000 * 100) / 100;
}

export function parseNginxLines(
  lines: string[],
  fileIndex: number,
  fileName: string,
  nextId: () => number,
  slowThresholdMs: number,
  referenceYear: number,
): LogRecord[] {
  const records: LogRecord[] = [];
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    if (!rawLine || !rawLine.trim()) continue;
    const { line } = stripCriPrefix(rawLine.trim());

    // 1. JSON access log
    if (line.startsWith('{') && line.endsWith('}')) {
      try {
        const obj = JSON.parse(line) as Record<string, unknown>;
        const rawTs = String(obj.time_iso8601 ?? obj.time_local ?? obj.time ?? obj.ts ?? '');
        const status = obj.status !== undefined ? Number(obj.status) : null;
        const reqRaw = String(obj.request ?? '');
        let method = String(obj.method ?? obj.request_method ?? '');
        let path = String(obj.uri ?? obj.request_uri ?? obj.path ?? '');
        if ((!method || !path) && reqRaw) {
          const rm = /^([A-Z]+)\s+(\S+)/.exec(reqRaw);
          if (rm) {
            method = method || rm[1];
            path = path || rm[2];
          }
        }
        const rt = parseSecondsToMs(
          obj.request_time !== undefined
            ? String(obj.request_time)
            : obj.rt !== undefined
              ? String(obj.rt)
              : undefined,
        );
        const urt = parseSecondsToMs(
          obj.upstream_response_time !== undefined ? String(obj.upstream_response_time) : undefined,
        );
        const level =
          status !== null && status >= 500
            ? 'ERROR'
            : status !== null && status >= 400
              ? 'WARN'
              : 'INFO';
        const isError = (status !== null && status >= 400) || (rt !== null && rt >= slowThresholdMs);
        records.push(
          createBaseRecord({
            id: nextId(),
            fileIndex,
            fileName,
            lineStart: i + 1,
            lineEnd: i + 1,
            source: 'nginx',
            timestampMs: parseTimestamp(rawTs, referenceYear),
            rawTimestamp: rawTs,
            level,
            statusCode: status !== null && !Number.isNaN(status) ? status : null,
            latencyMs: rt,
            upstreamLatencyMs: urt,
            method,
            path,
            normalizedPath: normalizeUrlPath(path),
            service: String(obj.host ?? obj.server_name ?? 'nginx'),
            message: `${method} ${path} -> ${status ?? '-'}`,
            raw: rawLine,
            isError,
          }),
        );
        continue;
      } catch {
        // fall through to regex
      }
    }

    // 2. Nginx error log
    const em = NGINX_ERR_RE.exec(line);
    if (em) {
      const rawTs = em[1];
      const lvl = normalizeLevel(em[2]);
      const msgBody = em[5];
      const reqMatch = /request:\s*"([A-Z]+)\s+(\S+)/.exec(msgBody);
      const method = reqMatch ? reqMatch[1] : '';
      const path = reqMatch ? reqMatch[2] : '';
      const statusHint = /upstream timed out/i.test(msgBody)
        ? 504
        : /Connection refused|upstream prematurely closed|no live upstreams/i.test(msgBody)
          ? 502
          : null;
      const errTypeMatch =
        /(upstream timed out|connect\(\) failed|upstream prematurely closed connection|no live upstreams|client intended to send too large body|SSL_do_handshake\(\) failed|open\(\) .* failed|limit_req)/i.exec(
          msgBody,
        );
      records.push(
        createBaseRecord({
          id: nextId(),
          fileIndex,
          fileName,
          lineStart: i + 1,
          lineEnd: i + 1,
          source: 'nginx',
          timestampMs: parseTimestamp(rawTs, referenceYear),
          rawTimestamp: rawTs,
          level: lvl === 'UNKNOWN' ? 'ERROR' : lvl,
          statusCode: statusHint,
          method,
          path,
          normalizedPath: normalizeUrlPath(path),
          pid: em[3],
          service: 'nginx-error',
          exceptionType: errTypeMatch ? errTypeMatch[1] : 'NginxError',
          message: msgBody,
          raw: rawLine,
          isError: lvl === 'ERROR' || lvl === 'FATAL' || lvl === 'WARN',
        }),
      );
      continue;
    }

    // 3. Nginx access log
    const am = NGINX_ACCESS_RE.exec(line);
    if (am) {
      const rawTs = am[3];
      const method = am[4];
      const path = am[5];
      const status = parseInt(am[6], 10);
      const tail = am[8] || '';

      let latencyMs: number | null = null;
      let upstreamLatencyMs: number | null = null;

      const rtM = /(?:request_time|rt)="?([\d.]+|-)"?/.exec(tail);
      if (rtM) latencyMs = parseSecondsToMs(rtM[1]);
      const urtM = /(?:upstream_response_time|urt)="?([\d.,\s-]+)"?/.exec(tail);
      if (urtM) upstreamLatencyMs = parseSecondsToMs(urtM[1]);

      if (latencyMs === null) {
        // Common trailing float duration: ... "UA" 0.245 0.240
        const trailing = /\s(\d+\.\d{2,4})(?:\s+(\d+\.\d{2,4}|-))?\s*$/.exec(tail);
        if (trailing) {
          latencyMs = parseSecondsToMs(trailing[1]);
          if (upstreamLatencyMs === null && trailing[2]) {
            upstreamLatencyMs = parseSecondsToMs(trailing[2]);
          }
        }
      }

      const level = status >= 500 ? 'ERROR' : status >= 400 ? 'WARN' : 'INFO';
      const isError = status >= 400 || (latencyMs !== null && latencyMs >= slowThresholdMs);
      const upstreamStatusM = /upstream_status="?(\d{3})/.exec(tail);
      const exceptionType =
        status >= 500
          ? `HTTP ${status}`
          : status === 499
            ? 'ClientClosed499'
            : status >= 400
              ? `HTTP ${status}`
              : latencyMs !== null && latencyMs >= slowThresholdMs
                ? 'SlowRequest'
                : '';
      records.push(
        createBaseRecord({
          id: nextId(),
          fileIndex,
          fileName,
          lineStart: i + 1,
          lineEnd: i + 1,
          source: 'nginx',
          timestampMs: parseTimestamp(rawTs, referenceYear),
          rawTimestamp: rawTs,
          level,
          statusCode: status,
          latencyMs,
          upstreamLatencyMs,
          method,
          path,
          normalizedPath: normalizeUrlPath(path),
          service: 'nginx',
          exceptionType,
          message: upstreamStatusM
            ? `${method} ${path} -> ${status} (upstream ${upstreamStatusM[1]})`
            : `${method} ${path} -> ${status}`,
          raw: rawLine,
          isError,
        }),
      );
      continue;
    }

    // Fallback generic line inside nginx file
    const isErr = /error|crit|alert|emerg|timeout|refused/i.test(line);
    records.push(
      createBaseRecord({
        id: nextId(),
        fileIndex,
        fileName,
        lineStart: i + 1,
        lineEnd: i + 1,
        source: 'nginx',
        level: isErr ? 'ERROR' : 'INFO',
        service: 'nginx',
        message: line.slice(0, 300),
        raw: rawLine,
        isError: isErr,
      }),
    );
  }
  return records;
}
