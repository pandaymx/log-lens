import type { LogLevel, LogRecord } from '../types.ts';
import {
  createBaseRecord,
  extractDurationMs,
  normalizeLevel,
  parseTimestamp,
  stripCriPrefix,
} from './detect.ts';

// Spring Boot: 2026-12-19T14:22:01.123+08:00 ERROR 1 --- [order-service] [http-nio-8080-exec-7] c.e.o.OrderService : msg
const SPRING_RE =
  /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+(\d+)\s+---\s+\[([^\]]*)\]\s+\[([^\]]*)\]\s+([^\s:]+)\s*:\s*(.*)$/;

// Logback / Log4j2: 2026-12-19 14:22:01.123 [thread] ERROR com.foo.Bar - msg
const LOGBACK_RE =
  /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+\[([^\]]*)\]\s+(TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+([^\s-]+)\s*[-:]\s*(.*)$/;

// Simple dated Java line: 2026-12-19 14:22:01.123 ERROR com.foo.Bar : msg
const SIMPLE_JAVA_RE =
  /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+([^\s:]+)\s*[:\-]\s*(.*)$/;

const FRAME_RE = /^\s*at\s+([A-Za-z0-9_.$<>[\]]+\([^)]*\))/;
const CAUSED_BY_RE = /^\s*Caused by:\s*([A-Za-z0-9_.$]+)(?::\s*(.*))?$/;
const EXC_LINE_RE = /^([A-Za-z0-9_.$]+(?:Exception|Error|Throwable))(?::\s*(.*))?$/;

export function extractJavaStackInfo(lines: string[], initialMessage: string): {
  exceptionType: string;
  rootMessage: string;
  stackFrames: string[];
} {
  let exceptionType = '';
  let rootMessage = initialMessage;
  const allFrames: string[] = [];
  let rootFrames: string[] = [];
  let sawCausedBy = false;

  for (const l of lines) {
    const cm = CAUSED_BY_RE.exec(l);
    if (cm) {
      sawCausedBy = true;
      exceptionType = cm[1];
      rootMessage = cm[2] ? `${cm[1]}: ${cm[2]}` : cm[1];
      rootFrames = [];
      continue;
    }
    const fm = FRAME_RE.exec(l);
    if (fm) {
      if (allFrames.length < 24) allFrames.push(fm[1]);
      if (sawCausedBy && rootFrames.length < 16) rootFrames.push(fm[1]);
      continue;
    }
    if (!exceptionType) {
      const em = EXC_LINE_RE.exec(l.trim());
      if (em) {
        exceptionType = em[1];
        rootMessage = em[2] ? `${em[1]}: ${em[2]}` : em[1];
      }
    }
  }

  return {
    exceptionType,
    rootMessage,
    stackFrames: rootFrames.length > 0 ? rootFrames : allFrames,
  };
}

export function parseJavaLines(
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
    level: LogLevel;
    pid: string;
    service: string;
    thread: string;
    logger: string;
    message: string;
    contLines: string[];
    rawLines: string[];
  } | null = null;

  const flush = () => {
    if (!current) return;
    const { exceptionType, rootMessage, stackFrames } = extractJavaStackInfo(
      current.contLines,
      current.message,
    );
    const fullText = `${current.message}\n${current.contLines.slice(0, 6).join('\n')}`;
    const latencyMs = extractDurationMs(fullText);
    const statusMatch = /\b(?:status|httpStatus|code)\s*[:=]\s*(4\d{2}|5\d{2})\b/i.exec(fullText);
    const statusCode = statusMatch ? parseInt(statusMatch[1], 10) : null;
    const isError =
      current.level === 'ERROR' ||
      current.level === 'FATAL' ||
      Boolean(exceptionType) ||
      (latencyMs !== null && latencyMs >= slowThresholdMs);

    records.push(
      createBaseRecord({
        id: nextId(),
        fileIndex,
        fileName,
        lineStart: current.lineStart,
        lineEnd: current.lineEnd,
        source: 'java',
        timestampMs: parseTimestamp(current.rawTs, referenceYear),
        rawTimestamp: current.rawTs,
        level: current.level,
        statusCode,
        latencyMs,
        pid: current.pid,
        service: current.service || current.logger || 'java',
        thread: current.thread,
        exceptionType,
        message: rootMessage || current.message,
        stackFrames,
        raw: current.rawLines.join('\n'),
        isError,
      }),
    );
    current = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    if (!rawLine || !rawLine.trim()) continue;
    const { line, timestamp } = stripCriPrefix(rawLine);

    let m = SPRING_RE.exec(line);
    if (m) {
      flush();
      current = {
        lineStart: i + 1,
        lineEnd: i + 1,
        rawTs: m[1],
        level: normalizeLevel(m[2]),
        pid: m[3],
        service: m[4].trim(),
        thread: m[5].trim(),
        logger: m[6].trim(),
        message: m[7],
        contLines: [],
        rawLines: [rawLine],
      };
      continue;
    }

    m = LOGBACK_RE.exec(line);
    if (m) {
      flush();
      current = {
        lineStart: i + 1,
        lineEnd: i + 1,
        rawTs: m[1],
        level: normalizeLevel(m[3]),
        pid: '',
        service: '',
        thread: m[2].trim(),
        logger: m[4].trim(),
        message: m[5],
        contLines: [],
        rawLines: [rawLine],
      };
      continue;
    }

    m = SIMPLE_JAVA_RE.exec(line);
    if (m) {
      flush();
      current = {
        lineStart: i + 1,
        lineEnd: i + 1,
        rawTs: m[1],
        level: normalizeLevel(m[2]),
        pid: '',
        service: m[3].trim(),
        thread: '',
        logger: m[3].trim(),
        message: m[4],
        contLines: [],
        rawLines: [rawLine],
      };
      continue;
    }

    // Continuation line (stacktrace, Caused by, Suppressed, ... N more, or indented lines)
    if (
      current &&
      current.rawLines.length < 120 &&
      (line.startsWith('\t') ||
        line.startsWith('  ') ||
        line.startsWith('at ') ||
        line.startsWith('Caused by:') ||
        line.startsWith('Suppressed:') ||
        line.startsWith('... ') ||
        EXC_LINE_RE.test(line.trim()))
    ) {
      current.lineEnd = i + 1;
      current.contLines.push(line);
      current.rawLines.push(rawLine);
      continue;
    }

    flush();
    // JSON Java log (logstash-logback-encoder)
    if (line.trim().startsWith('{') && line.trim().endsWith('}')) {
      try {
        const obj = JSON.parse(line.trim()) as Record<string, unknown>;
        const rawTs = String(obj['@timestamp'] ?? obj.timestamp ?? obj.time ?? timestamp ?? '');
        const lvl = normalizeLevel(String(obj.level ?? 'INFO'));
        const stack = typeof obj.stack_trace === 'string' ? obj.stack_trace.split('\n') : [];
        const msg = String(obj.message ?? obj.msg ?? '');
        const { exceptionType, rootMessage, stackFrames } = extractJavaStackInfo(stack, msg);
        records.push(
          createBaseRecord({
            id: nextId(),
            fileIndex,
            fileName,
            lineStart: i + 1,
            lineEnd: i + 1,
            source: 'java',
            timestampMs: parseTimestamp(rawTs, referenceYear),
            rawTimestamp: rawTs,
            level: lvl,
            service: String(obj.service ?? obj.app ?? obj.logger_name ?? 'java'),
            thread: String(obj.thread_name ?? ''),
            exceptionType,
            message: rootMessage || msg,
            stackFrames,
            raw: rawLine,
            isError: lvl === 'ERROR' || lvl === 'FATAL' || Boolean(exceptionType),
          }),
        );
        continue;
      } catch {
        // fallback below
      }
    }

    const isErr = /ERROR|FATAL|Exception|Error:/i.test(line);
    records.push(
      createBaseRecord({
        id: nextId(),
        fileIndex,
        fileName,
        lineStart: i + 1,
        lineEnd: i + 1,
        source: 'java',
        timestampMs: timestamp ? parseTimestamp(timestamp, referenceYear) : null,
        rawTimestamp: timestamp || '',
        level: isErr ? 'ERROR' : 'INFO',
        service: 'java',
        message: line.trim().slice(0, 300),
        raw: rawLine,
        isError: isErr,
      }),
    );
  }
  flush();
  return records;
}
