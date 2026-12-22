import type { LogLevel, LogRecord } from '../types.ts';
import {
  createBaseRecord,
  normalizeLevel,
  normalizeUrlPath,
  parseTimestamp,
} from './detect.ts';
import { extractJavaStackInfo } from './java.ts';

// threadtime: 12-19 14:22:01.123  4821  4821 E AndroidRuntime: FATAL EXCEPTION: main
// or with year: 2026-12-19 14:22:01.123  4821  4821 E AndroidRuntime: ...
const THREADTIME_RE =
  /^((?:\d{4}-)?\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+([^:]+?)\s*:\s*(.*)$/;

// brief: E/AndroidRuntime( 4821): java.lang.NullPointerException: ...
const BRIEF_RE = /^([VDIWEFA])\/([^(]+?)\(\s*(\d+)\):\s*(.*)$/;

// OkHttp / Ktor response line: <-- 504 https://api.example.com/api/v1/orders (30012ms)
const OKHTTP_RE = /<--\s+(\d{3})(?:\s+[A-Za-z ]+)?\s+(https?:\/\/\S+)\s+\((\d+(?:\.\d+)?)ms\)/;

// ANR line: ANR in com.example.app (com.example.app/.MainActivity)
const ANR_RE = /ANR in\s+(\S+)/;

// Native crash: Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR)
const NATIVE_RE = /Fatal signal\s+(\d+\s*\([^)]+\))/;

interface LogcatEntry {
  lineNum: number;
  rawTs: string;
  pid: string;
  tid: string;
  level: LogLevel;
  tag: string;
  msg: string;
  raw: string;
}

function isCrashTag(tag: string): boolean {
  const t = tag.trim();
  return t === 'AndroidRuntime' || t === 'System.err' || t === 'CrashReport' || t === 'DEBUG';
}

export function parseLogcatLines(
  lines: string[],
  fileIndex: number,
  fileName: string,
  nextId: () => number,
  slowThresholdMs: number,
  referenceYear: number,
): LogRecord[] {
  const entries: LogcatEntry[] = [];
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    if (!rawLine || !rawLine.trim()) continue;
    const line = rawLine.trim();
    if (line.startsWith('--------- beginning of ')) continue;

    let m = THREADTIME_RE.exec(line);
    if (m) {
      entries.push({
        lineNum: i + 1,
        rawTs: m[1],
        pid: m[2],
        tid: m[3],
        level: normalizeLevel(m[4]),
        tag: m[5].trim(),
        msg: m[6],
        raw: rawLine,
      });
      continue;
    }

    m = BRIEF_RE.exec(line);
    if (m) {
      entries.push({
        lineNum: i + 1,
        rawTs: '',
        pid: m[3],
        tid: m[3],
        level: normalizeLevel(m[1]),
        tag: m[2].trim(),
        msg: m[4],
        raw: rawLine,
      });
      continue;
    }

    // Attach bare continuation lines if previous exists
    if (entries.length > 0 && (line.startsWith('at ') || line.startsWith('Caused by:') || rawLine.startsWith('\t'))) {
      const prev = entries[entries.length - 1];
      prev.msg += `\n${line}`;
      prev.raw += `\n${rawLine}`;
      continue;
    }

    entries.push({
      lineNum: i + 1,
      rawTs: '',
      pid: '',
      tid: '',
      level: /FATAL|Exception|ANR in/i.test(line) ? 'ERROR' : 'INFO',
      tag: 'logcat',
      msg: line,
      raw: rawLine,
    });
  }

  // Group consecutive crash-tag lines from the same PID/TID into single crash records
  const records: LogRecord[] = [];
  let i = 0;
  while (i < entries.length) {
    const e = entries[i];

    // Check ANR block
    if (ANR_RE.test(e.msg)) {
      const start = i;
      const rawLines = [e.raw];
      const msgLines = [e.msg];
      let reason = '';
      i++;
      while (i < entries.length && rawLines.length < 30 && (entries[i].tag === e.tag || entries[i].tag === 'ActivityManager')) {
        if (entries[i].msg.startsWith('Reason:')) reason = entries[i].msg;
        rawLines.push(entries[i].raw);
        msgLines.push(entries[i].msg);
        i++;
        if (reason) break;
      }
      records.push(
        createBaseRecord({
          id: nextId(),
          fileIndex,
          fileName,
          lineStart: entries[start].lineNum,
          lineEnd: entries[i - 1].lineNum,
          source: 'logcat',
          timestampMs: parseTimestamp(e.rawTs, referenceYear),
          rawTimestamp: e.rawTs,
          level: 'FATAL',
          pid: e.pid,
          thread: e.tid,
          service: e.tag,
          exceptionType: 'Android::ANR',
          message: reason ? `${e.msg} | ${reason}` : e.msg,
          raw: rawLines.join('\n'),
          isError: true,
        }),
      );
      continue;
    }

    // Check Java/Kotlin fatal/crash stacktrace group
    if (
      isCrashTag(e.tag) &&
      (e.level === 'ERROR' || e.level === 'FATAL' || /FATAL EXCEPTION|Exception|Error|Fatal signal/.test(e.msg))
    ) {
      const start = i;
      const msgLines = [e.msg];
      const rawLines = [e.raw];
      i++;
      while (
        i < entries.length &&
        rawLines.length < 100 &&
        entries[i].tag === e.tag &&
        entries[i].pid === e.pid &&
        entries[i].tid === e.tid
      ) {
        const nextMsg = entries[i].msg;
        if (nextMsg.startsWith('FATAL EXCEPTION:') && msgLines.length > 1) break;
        msgLines.push(nextMsg);
        rawLines.push(entries[i].raw);
        i++;
      }

      const nm = NATIVE_RE.exec(e.msg);
      if (nm) {
        records.push(
          createBaseRecord({
            id: nextId(),
            fileIndex,
            fileName,
            lineStart: entries[start].lineNum,
            lineEnd: entries[i - 1].lineNum,
            source: 'logcat',
            timestampMs: parseTimestamp(e.rawTs, referenceYear),
            rawTimestamp: e.rawTs,
            level: 'FATAL',
            pid: e.pid,
            thread: e.tid,
            service: e.tag,
            exceptionType: `Native::${nm[1]}`,
            message: e.msg,
            stackFrames: msgLines.slice(1, 16).filter((l) => /backtrace:|#\d+/.test(l)),
            raw: rawLines.join('\n'),
            isError: true,
          }),
        );
        continue;
      }

      const { exceptionType, rootMessage, stackFrames } = extractJavaStackInfo(msgLines, e.msg);
      records.push(
        createBaseRecord({
          id: nextId(),
          fileIndex,
          fileName,
          lineStart: entries[start].lineNum,
          lineEnd: entries[i - 1].lineNum,
          source: 'logcat',
          timestampMs: parseTimestamp(e.rawTs, referenceYear),
          rawTimestamp: e.rawTs,
          level: e.msg.includes('FATAL EXCEPTION') ? 'FATAL' : e.level,
          pid: e.pid,
          thread: e.tid,
          service: e.tag,
          exceptionType: exceptionType || 'Android::RuntimeError',
          message: rootMessage || e.msg,
          stackFrames,
          raw: rawLines.join('\n'),
          isError: true,
        }),
      );
      continue;
    }

    // Check OkHttp/Ktor HTTP response lines
    const om = OKHTTP_RE.exec(e.msg);
    if (om) {
      const status = parseInt(om[1], 10);
      const url = om[2];
      const latencyMs = parseFloat(om[3]);
      const lvl: LogLevel = status >= 500 ? 'ERROR' : status >= 400 ? 'WARN' : e.level;
      const isError = status >= 400 || latencyMs >= slowThresholdMs;
      records.push(
        createBaseRecord({
          id: nextId(),
          fileIndex,
          fileName,
          lineStart: e.lineNum,
          lineEnd: e.lineNum,
          source: 'logcat',
          timestampMs: parseTimestamp(e.rawTs, referenceYear),
          rawTimestamp: e.rawTs,
          level: lvl,
          statusCode: status,
          latencyMs,
          path: url,
          normalizedPath: normalizeUrlPath(url),
          pid: e.pid,
          thread: e.tid,
          service: e.tag,
          exceptionType: status >= 400 ? `HTTP ${status}` : latencyMs >= slowThresholdMs ? 'SlowRequest' : '',
          message: e.msg,
          raw: e.raw,
          isError,
        }),
      );
      i++;
      continue;
    }

    const isUnresolved = /UnresolvedAddressException|UnknownHostException|SocketTimeoutException|ConnectException/i.test(e.msg);
    const isErr = e.level === 'ERROR' || e.level === 'FATAL' || isUnresolved;
    let exceptionType = '';
    if (isUnresolved) {
      const em = /(UnresolvedAddressException|UnknownHostException|SocketTimeoutException|ConnectException)/.exec(e.msg);
      exceptionType = em ? em[1] : 'NetworkError';
    }
    records.push(
      createBaseRecord({
        id: nextId(),
        fileIndex,
        fileName,
        lineStart: e.lineNum,
        lineEnd: e.lineNum,
        source: 'logcat',
        timestampMs: parseTimestamp(e.rawTs, referenceYear),
        rawTimestamp: e.rawTs,
        level: isUnresolved ? 'ERROR' : e.level,
        pid: e.pid,
        thread: e.tid,
        service: e.tag,
        exceptionType,
        message: e.msg,
        raw: e.raw,
        isError: isErr,
      }),
    );
    i++;
  }

  return records;
}
