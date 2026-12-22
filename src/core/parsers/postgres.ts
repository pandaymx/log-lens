import type { LogRecord } from '../types.ts';
import {
  createBaseRecord,
  normalizeLevel,
  normalizeSql,
  parseTimestamp,
  stripCriPrefix,
} from './detect.ts';

// 2026-12-19 14:22:01.123 CST [4182] app_user@shop_prod ERROR:  deadlock detected
// 2026-12-19 14:22:01.123 UTC [4182] LOG:  duration: 1423.456 ms  execute <unnamed>: SELECT ...
// 2026-12-19 14:22:01.123 +08 [4182]: [2-1] user=app_user,db=shop_prod,app=... LOG:  duration: 812.3 ms  statement: ...
const PG_HEADER_RE =
  /^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s+(?:UTC|GMT|CST|[A-Z]{2,5}|[+-]\d{2}:?\d{2}))?)\s+\[(\d+)\](?:\s*:\s*\[[^\]]+\])?(?:\s+([^:\s]+))?\s+(LOG|ERROR|WARNING|WARN|FATAL|PANIC|DETAIL|HINT|CONTEXT|STATEMENT|QUERY|INFO|DEBUG\d*|NOTICE):\s*(.*)$/;

const PG_DURATION_RE =
  /duration:\s*(\d+(?:\.\d+)?)\s*ms(?:\s+(?:execute|statement|parse|bind)(?:\s+[^:]+)?:?\s*(.*))?/i;

const PG_CONT_RE = /^\s*(?:\t+|(?:DETAIL|HINT|CONTEXT|STATEMENT|QUERY):\s+)/;

function extractUserDb(meta: string | undefined): { user: string; db: string } {
  if (!meta) return { user: '', db: '' };
  if (meta.includes('@')) {
    const [u, d] = meta.split('@');
    return { user: u || '', db: d || '' };
  }
  const um = /user=([^,\s]+)/.exec(meta);
  const dm = /db=([^,\s]+)/.exec(meta);
  return { user: um ? um[1] : '', db: dm ? dm[1] : '' };
}

function classifyPgException(msg: string, level: string): string {
  if (/deadlock detected/i.test(msg)) return 'PG::DeadlockDetected(40P01)';
  if (/lock timeout|canceling statement due to lock timeout/i.test(msg)) return 'PG::LockTimeout(55P03)';
  if (/statement timeout|canceling statement due to statement timeout/i.test(msg)) return 'PG::StatementTimeout(57014)';
  if (/too many clients|remaining connection slots/i.test(msg)) return 'PG::TooManyConnections(53300)';
  if (/duplicate key value violates unique constraint/i.test(msg)) return 'PG::UniqueViolation(23505)';
  if (/violates foreign key constraint/i.test(msg)) return 'PG::ForeignKeyViolation(23503)';
  if (/out of memory/i.test(msg)) return 'PG::OutOfMemory(53200)';
  if (/could not serialize access/i.test(msg)) return 'PG::SerializationFailure(40001)';
  if (/connection (?:reset|closed|to server was lost)|unexpected EOF/i.test(msg)) return 'PG::ConnectionLost';
  if (level === 'ERROR' || level === 'FATAL' || level === 'PANIC') return `PG::${level}`;
  return '';
}

export function parsePostgresLines(
  lines: string[],
  fileIndex: number,
  fileName: string,
  nextId: () => number,
  slowThresholdMs: number,
  referenceYear: number,
): LogRecord[] {
  const records: LogRecord[] = [];
  let current: {
    lineStart: number;
    lineEnd: number;
    rawTs: string;
    pid: string;
    user: string;
    db: string;
    pgLevel: string;
    message: string;
    statement: string;
    detail: string;
    rawLines: string[];
  } | null = null;

  const flush = () => {
    if (!current) return;
    const raw = current.rawLines.join('\n');
    const dm = PG_DURATION_RE.exec(current.message);
    const latencyMs = dm ? Math.round(parseFloat(dm[1]) * 100) / 100 : null;
    const rawSql = (dm && dm[2] ? dm[2] : current.statement).trim();
    const sqlTemplate = rawSql ? normalizeSql(rawSql) : '';
    const isSlow = latencyMs !== null && latencyMs >= slowThresholdMs;

    let level = normalizeLevel(current.pgLevel);
    if (current.pgLevel === 'LOG') {
      level = isSlow ? 'WARN' : 'INFO';
    }
    const isError =
      level === 'ERROR' ||
      level === 'FATAL' ||
      isSlow;

    let exceptionType = classifyPgException(current.message, current.pgLevel);
    if (!exceptionType && isSlow) {
      exceptionType = 'PG::SlowQuery';
    }

    const msgCombined = current.detail
      ? `${current.message} | DETAIL: ${current.detail}`
      : current.message;

    records.push(
      createBaseRecord({
        id: nextId(),
        fileIndex,
        fileName,
        lineStart: current.lineStart,
        lineEnd: current.lineEnd,
        source: 'postgres',
        timestampMs: parseTimestamp(current.rawTs, referenceYear),
        rawTimestamp: current.rawTs,
        level,
        latencyMs,
        sqlTemplate,
        dbName: current.db,
        dbUser: current.user,
        pid: current.pid,
        service: current.db ? `postgres/${current.db}` : 'postgres',
        exceptionType,
        message: msgCombined,
        raw,
        isError,
      }),
    );
    current = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    if (!rawLine || !rawLine.trim()) continue;
    const { line } = stripCriPrefix(rawLine);

    const hm = PG_HEADER_RE.exec(line);
    if (hm) {
      const pgLevel = hm[4];
      const body = hm[5];
      if (
        current &&
        (pgLevel === 'DETAIL' || pgLevel === 'HINT' || pgLevel === 'CONTEXT' || pgLevel === 'STATEMENT' || pgLevel === 'QUERY')
      ) {
        current.lineEnd = i + 1;
        current.rawLines.push(rawLine);
        if (pgLevel === 'STATEMENT' || pgLevel === 'QUERY') {
          current.statement = current.statement ? `${current.statement} ${body}` : body;
        } else if (pgLevel === 'DETAIL') {
          current.detail = current.detail ? `${current.detail} ${body}` : body;
        }
        continue;
      }
      flush();
      const { user, db } = extractUserDb(hm[3]);
      current = {
        lineStart: i + 1,
        lineEnd: i + 1,
        rawTs: hm[1],
        pid: hm[2],
        user,
        db,
        pgLevel,
        message: body,
        statement: '',
        detail: '',
        rawLines: [rawLine],
      };
      continue;
    }

    if (current && (PG_CONT_RE.test(line) || (!/^\d{4}-\d{2}-\d{2}/.test(line) && current.rawLines.length < 40))) {
      current.lineEnd = i + 1;
      current.rawLines.push(rawLine);
      const trimmed = line.trim();
      if (/^STATEMENT:\s*/i.test(trimmed) || /^QUERY:\s*/i.test(trimmed)) {
        current.statement = trimmed.replace(/^(?:STATEMENT|QUERY):\s*/i, '');
      } else if (/^DETAIL:\s*/i.test(trimmed)) {
        current.detail = trimmed.replace(/^DETAIL:\s*/i, '');
      } else if (current.statement) {
        current.statement += ` ${trimmed}`;
      } else {
        current.message += ` ${trimmed}`;
      }
      continue;
    }

    flush();
    const isErr = /error|fatal|panic|deadlock|timeout/i.test(line);
    const dm = PG_DURATION_RE.exec(line);
    const latencyMs = dm ? Math.round(parseFloat(dm[1]) * 100) / 100 : null;
    records.push(
      createBaseRecord({
        id: nextId(),
        fileIndex,
        fileName,
        lineStart: i + 1,
        lineEnd: i + 1,
        source: 'postgres',
        level: isErr ? 'ERROR' : latencyMs !== null && latencyMs >= slowThresholdMs ? 'WARN' : 'INFO',
        latencyMs,
        sqlTemplate: dm && dm[2] ? normalizeSql(dm[2]) : '',
        service: 'postgres',
        exceptionType: isErr ? classifyPgException(line, 'ERROR') : latencyMs !== null && latencyMs >= slowThresholdMs ? 'PG::SlowQuery' : '',
        message: line.trim().slice(0, 300),
        raw: rawLine,
        isError: isErr || (latencyMs !== null && latencyMs >= slowThresholdMs),
      }),
    );
  }
  flush();
  return records;
}
