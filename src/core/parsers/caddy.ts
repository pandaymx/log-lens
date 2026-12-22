import type { LogRecord } from '../types.ts';
import {
  createBaseRecord,
  normalizeLevel,
  normalizeUrlPath,
  parseTimestamp,
  stripCriPrefix,
} from './detect.ts';

const CADDY_CLF_RE =
  /^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+HTTP\/[\d.]+)?"\s+(\d{3})\s+(\d+|-)/;

export function parseCaddyLines(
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

    if (line.startsWith('{') && line.endsWith('}')) {
      try {
        const obj = JSON.parse(line) as Record<string, unknown>;
        const rawTs = obj.ts !== undefined ? String(obj.ts) : String(obj.time ?? obj.timestamp ?? '');
        const req = (obj.request && typeof obj.request === 'object'
          ? obj.request
          : {}) as Record<string, unknown>;
        const method = String(req.method ?? obj.method ?? '');
        const path = String(req.uri ?? req.path ?? obj.uri ?? '');
        const status = obj.status !== undefined && obj.status !== null ? Number(obj.status) : null;
        // Caddy logs duration in seconds (float)
        const durationMs =
          typeof obj.duration === 'number' && Number.isFinite(obj.duration)
            ? Math.round(obj.duration * 1000 * 100) / 100
            : null;
        const rawLvl = normalizeLevel(String(obj.level ?? 'INFO'));
        const level =
          rawLvl !== 'UNKNOWN'
            ? rawLvl
            : status !== null && status >= 500
              ? 'ERROR'
              : status !== null && status >= 400
                ? 'WARN'
                : 'INFO';
        const errStr = obj.error ? String(obj.error) : obj.err ? String(obj.err) : '';
        const msg = String(obj.msg ?? '');
        const host = String(req.host ?? obj.logger ?? 'caddy');
        const isError =
          level === 'ERROR' ||
          level === 'FATAL' ||
          Boolean(errStr) ||
          (status !== null && status >= 400) ||
          (durationMs !== null && durationMs >= slowThresholdMs);

        const exceptionType = errStr
          ? errStr.split(':')[0].slice(0, 64)
          : status !== null && status >= 400
            ? `HTTP ${status}`
            : durationMs !== null && durationMs >= slowThresholdMs
              ? 'SlowRequest'
              : '';

        records.push(
          createBaseRecord({
            id: nextId(),
            fileIndex,
            fileName,
            lineStart: i + 1,
            lineEnd: i + 1,
            source: 'caddy',
            timestampMs: parseTimestamp(rawTs, referenceYear),
            rawTimestamp: rawTs,
            level: status !== null && status >= 500 ? 'ERROR' : level,
            statusCode: status !== null && !Number.isNaN(status) ? status : null,
            latencyMs: durationMs,
            method,
            path,
            normalizedPath: normalizeUrlPath(path),
            service: host || 'caddy',
            exceptionType,
            message: errStr
              ? `${msg ? `${msg}: ` : ''}${errStr}`
              : method && path
                ? `${method} ${path} -> ${status ?? '-'} (${msg || 'handled request'})`
                : msg || line.slice(0, 240),
            raw: rawLine,
            isError,
          }),
        );
        continue;
      } catch {
        // fall through to CLF
      }
    }

    const cm = CADDY_CLF_RE.exec(line);
    if (cm) {
      const status = parseInt(cm[6], 10);
      const method = cm[4];
      const path = cm[5];
      const level = status >= 500 ? 'ERROR' : status >= 400 ? 'WARN' : 'INFO';
      records.push(
        createBaseRecord({
          id: nextId(),
          fileIndex,
          fileName,
          lineStart: i + 1,
          lineEnd: i + 1,
          source: 'caddy',
          timestampMs: parseTimestamp(cm[3], referenceYear),
          rawTimestamp: cm[3],
          level,
          statusCode: status,
          method,
          path,
          normalizedPath: normalizeUrlPath(path),
          service: 'caddy',
          exceptionType: status >= 400 ? `HTTP ${status}` : '',
          message: `${method} ${path} -> ${status}`,
          raw: rawLine,
          isError: status >= 400,
        }),
      );
      continue;
    }

    const isErr = /error|panic|timeout|refused|failed/i.test(line);
    records.push(
      createBaseRecord({
        id: nextId(),
        fileIndex,
        fileName,
        lineStart: i + 1,
        lineEnd: i + 1,
        source: 'caddy',
        level: isErr ? 'ERROR' : 'INFO',
        service: 'caddy',
        message: line.slice(0, 300),
        raw: rawLine,
        isError: isErr,
      }),
    );
  }
  return records;
}
