import type { LogLevel, LogRecord } from '../types.ts';
import {
  createBaseRecord,
  extractDurationMs,
  normalizeLevel,
  normalizeUrlPath,
  parseGoDurationMs,
  parseTimestamp,
  stripCriPrefix,
} from './detect.ts';

// [GIN] 2026/12/19 - 14:22:01 | 500 |  1.2345s |   10.0.0.12 | POST     "/api/im/send"
const GIN_RE =
  /^\[GIN\]\s+(\d{4}\/\d{2}\/\d{2})\s+-\s+(\d{2}:\d{2}:\d{2})\s+\|\s*(\d{3})\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([A-Z]+)\s+"([^"]+)"/;

// logfmt: time="2026-12-19T14:22:01Z" level=error msg="rpc failed" latency=1.2s
const LOGFMT_KV_RE = /([a-zA-Z0-9_.-]+)=("(?:\\.|[^"])*"|\S+)/g;

function extractGoFrames(lines: string[]): string[] {
  const frames: string[] = [];
  for (let i = 0; i < lines.length && frames.length < 20; i++) {
    const l = lines[i].trim();
    if (!l || l.startsWith('goroutine ') || l.startsWith('created by ')) continue;
    // Strip pointer args like (0xc00012a000, 0x10)
    if (/\.(?:go):\d+/.test(l)) {
      const cleaned = l.replace(/\s+\+0x[0-9a-f]+/gi, '');
      const prev = i > 0 ? lines[i - 1].trim() : '';
      if (prev && !prev.startsWith('goroutine ') && !/\.go:\d+/.test(prev) && !prev.startsWith('panic:')) {
        const fn = prev.replace(/\([^)]*\)\s*$/, '');
        frames.push(`${fn} @ ${cleaned}`);
      } else {
        frames.push(cleaned);
      }
    }
  }
  return frames;
}

function classifyGoError(msg: string, err: string): string {
  const text = `${err} ${msg}`;
  if (/nil pointer dereference/i.test(text)) return 'Go::NilPointerPanic';
  if (/index out of range/i.test(text)) return 'Go::IndexOutOfRange';
  if (/context deadline exceeded/i.test(text)) return 'Go::ContextDeadlineExceeded';
  if (/context canceled/i.test(text)) return 'Go::ContextCanceled';
  if (/connection refused/i.test(text)) return 'Go::ConnectionRefused';
  if (/broken pipe|connection reset by peer/i.test(text)) return 'Go::ConnectionReset';
  if (/concurrent map (?:writes|read and map write)/i.test(text)) return 'Go::ConcurrentMapPanic';
  if (/panic:/i.test(text)) return 'Go::Panic';
  return '';
}

export function parseGoLines(
  lines: string[],
  fileIndex: number,
  fileName: string,
  nextId: () => number,
  slowThresholdMs: number,
  referenceYear: number,
): LogRecord[] {
  const records: LogRecord[] = [];
  let i = 0;

  while (i < lines.length) {
    const rawLine = lines[i];
    if (!rawLine || !rawLine.trim()) {
      i++;
      continue;
    }
    const { line, timestamp } = stripCriPrefix(rawLine.trim());

    // 1. Go panic / fatal error multiline block
    if (/^(?:panic|fatal error):\s*/.test(line)) {
      const start = i;
      const block = [rawLine];
      i++;
      while (i < lines.length && block.length < 100) {
        const next = lines[i];
        if (!next.trim()) {
          // Allow blank line between panic header and goroutine stack
          if (i + 1 < lines.length && /^goroutine\s+\d+/.test(lines[i + 1].trim())) {
            block.push(next);
            i++;
            continue;
          }
          break;
        }
        if (/^(?:\{|\[GIN\]|\d{4}-\d{2}-\d{2}T)/.test(next.trim())) break;
        block.push(next);
        i++;
      }
      const frames = extractGoFrames(block.slice(1));
      const excType = classifyGoError(line, '') || 'Go::Panic';
      records.push(
        createBaseRecord({
          id: nextId(),
          fileIndex,
          fileName,
          lineStart: start + 1,
          lineEnd: i,
          source: 'go',
          timestampMs: timestamp ? parseTimestamp(timestamp, referenceYear) : null,
          rawTimestamp: timestamp || '',
          level: 'FATAL',
          service: 'go-runtime',
          exceptionType: excType,
          message: line.replace(/0x[0-9a-f]+/gi, '0xADDR'),
          stackFrames: frames,
          raw: block.join('\n'),
          isError: true,
        }),
      );
      continue;
    }

    // 2. JSON structured Go log (Zap / Zerolog / Slog)
    if (line.startsWith('{') && line.endsWith('}')) {
      try {
        const obj = JSON.parse(line) as Record<string, unknown>;
        const rawTs = String(obj.ts ?? obj.time ?? obj.timestamp ?? timestamp ?? '');
        const lvl = normalizeLevel(String(obj.level ?? obj.lvl ?? 'INFO'));
        const msg = String(obj.msg ?? obj.message ?? '');
        const errStr = obj.error ? String(obj.error) : obj.err ? String(obj.err) : '';
        const statusRaw = obj.status ?? obj.status_code ?? obj.code;
        const statusCode =
          typeof statusRaw === 'number' && statusRaw >= 100 && statusRaw <= 599
            ? statusRaw
            : null;
        const latencyMs =
          parseGoDurationMs(obj.latency ?? obj.duration ?? obj.elapsed) ??
          (typeof obj.cost_ms === 'number' ? obj.cost_ms : typeof obj.latency_ms === 'number' ? obj.latency_ms : null);
        const path = String(obj.path ?? obj.uri ?? '');
        const method = String(obj.method ?? '');
        const caller = String(obj.caller ?? obj.service ?? 'go');
        const stackStr = typeof obj.stacktrace === 'string' ? obj.stacktrace : '';
        const frames = stackStr ? extractGoFrames(stackStr.split('\n')) : caller && caller !== 'go' ? [caller] : [];
        const excType =
          classifyGoError(msg, errStr) ||
          (statusCode !== null && statusCode >= 400 ? `HTTP ${statusCode}` : '') ||
          (latencyMs !== null && latencyMs >= slowThresholdMs ? 'SlowRequest' : '') ||
          (errStr ? errStr.split(':')[0].slice(0, 64) : '');
        const isError =
          lvl === 'ERROR' ||
          lvl === 'FATAL' ||
          Boolean(errStr) ||
          (statusCode !== null && statusCode >= 400) ||
          (latencyMs !== null && latencyMs >= slowThresholdMs);

        records.push(
          createBaseRecord({
            id: nextId(),
            fileIndex,
            fileName,
            lineStart: i + 1,
            lineEnd: i + 1,
            source: 'go',
            timestampMs: parseTimestamp(rawTs, referenceYear),
            rawTimestamp: rawTs,
            level: statusCode !== null && statusCode >= 500 ? 'ERROR' : lvl,
            statusCode,
            latencyMs,
            method,
            path,
            normalizedPath: normalizeUrlPath(path),
            service: String(obj.service ?? obj.app ?? (caller.includes('/') ? caller.split('/')[0] : 'go')),
            exceptionType: excType,
            message: errStr ? `${msg}: ${errStr}` : msg,
            stackFrames: frames,
            raw: rawLine,
            isError,
          }),
        );
        i++;
        continue;
      } catch {
        // fallback below
      }
    }

    // 3. Gin HTTP log
    const gm = GIN_RE.exec(line);
    if (gm) {
      const rawTs = `${gm[1]} ${gm[2]}`;
      const status = parseInt(gm[3], 10);
      const latencyMs = parseGoDurationMs(gm[4]);
      const method = gm[6];
      const path = gm[7];
      const lvl: LogLevel = status >= 500 ? 'ERROR' : status >= 400 ? 'WARN' : 'INFO';
      records.push(
        createBaseRecord({
          id: nextId(),
          fileIndex,
          fileName,
          lineStart: i + 1,
          lineEnd: i + 1,
          source: 'go',
          timestampMs: parseTimestamp(rawTs, referenceYear),
          rawTimestamp: rawTs,
          level: lvl,
          statusCode: status,
          latencyMs,
          method,
          path,
          normalizedPath: normalizeUrlPath(path),
          service: 'go-gin',
          exceptionType: status >= 400 ? `HTTP ${status}` : latencyMs !== null && latencyMs >= slowThresholdMs ? 'SlowRequest' : '',
          message: `${method} ${path} -> ${status}`,
          raw: rawLine,
          isError: status >= 400 || (latencyMs !== null && latencyMs >= slowThresholdMs),
        }),
      );
      i++;
      continue;
    }

    // 4. logfmt
    if (/\b(?:level|lvl)=\w+/.test(line) && /\bmsg=/.test(line)) {
      const kv: Record<string, string> = {};
      LOGFMT_KV_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = LOGFMT_KV_RE.exec(line)) !== null) {
        let v = m[2];
        if (v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1).replace(/\\"/g, '"');
        kv[m[1]] = v;
      }
      const rawTs = kv.time || kv.ts || timestamp || '';
      const lvl = normalizeLevel(kv.level || kv.lvl);
      const msg = kv.msg || '';
      const errStr = kv.err || kv.error || '';
      const latencyMs = parseGoDurationMs(kv.latency || kv.duration || kv.elapsed);
      const isError =
        lvl === 'ERROR' || lvl === 'FATAL' || Boolean(errStr) || (latencyMs !== null && latencyMs >= slowThresholdMs);
      records.push(
        createBaseRecord({
          id: nextId(),
          fileIndex,
          fileName,
          lineStart: i + 1,
          lineEnd: i + 1,
          source: 'go',
          timestampMs: parseTimestamp(rawTs, referenceYear),
          rawTimestamp: rawTs,
          level: lvl,
          latencyMs,
          service: kv.service || kv.caller || 'go',
          exceptionType: classifyGoError(msg, errStr),
          message: errStr ? `${msg}: ${errStr}` : msg,
          raw: rawLine,
          isError,
        }),
      );
      i++;
      continue;
    }

    // Fallback plain Go line
    const isErr = /error|fatal|panic|deadline exceeded|refused/i.test(line);
    records.push(
      createBaseRecord({
        id: nextId(),
        fileIndex,
        fileName,
        lineStart: i + 1,
        lineEnd: i + 1,
        source: 'go',
        timestampMs: timestamp ? parseTimestamp(timestamp, referenceYear) : null,
        rawTimestamp: timestamp || '',
        level: isErr ? 'ERROR' : 'INFO',
        latencyMs: extractDurationMs(line),
        service: 'go',
        exceptionType: classifyGoError(line, ''),
        message: line.slice(0, 300),
        raw: rawLine,
        isError: isErr,
      }),
    );
    i++;
  }

  return records;
}
