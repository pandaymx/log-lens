import type { LogInput, LogRecord, LogSourceType, ParsedFileSummary } from '../types.ts';
import { parseCaddyLines } from './caddy.ts';
import {
  createBaseRecord,
  detectSource,
  extractDurationMs,
  normalizeLevel,
  parseTimestamp,
  splitLinesFast,
} from './detect.ts';
import { parseGoLines } from './go.ts';
import { parseJavaLines } from './java.ts';
import { parseLogcatLines } from './logcat.ts';
import { parseNginxLines } from './nginx.ts';
import { parsePostgresLines } from './postgres.ts';

function parseGenericLines(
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
    const line = rawLine.trim();
    const tsMatch = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/.exec(line);
    const lvlMatch = /\b(FATAL|PANIC|ERROR|ERR|WARN|WARNING|INFO|DEBUG|TRACE)\b/i.exec(line);
    const level = lvlMatch ? normalizeLevel(lvlMatch[1]) : 'INFO';
    const latencyMs = extractDurationMs(line);
    const isError =
      level === 'ERROR' ||
      level === 'FATAL' ||
      (latencyMs !== null && latencyMs >= slowThresholdMs) ||
      /\b(exception|traceback|timeout|refused)\b/i.test(line);
    records.push(
      createBaseRecord({
        id: nextId(),
        fileIndex,
        fileName,
        lineStart: i + 1,
        lineEnd: i + 1,
        source: 'generic',
        timestampMs: tsMatch ? parseTimestamp(tsMatch[1], referenceYear) : null,
        rawTimestamp: tsMatch ? tsMatch[1] : '',
        level: isError && level === 'INFO' ? 'ERROR' : level,
        latencyMs,
        service: fileName,
        message: line.slice(0, 320),
        raw: rawLine,
        isError,
      }),
    );
  }
  return records;
}

export function inferReferenceYear(inputs: LogInput[]): number {
  for (const input of inputs) {
    const sample = input.content.slice(0, 4096);
    const m = /\b(20\d{2})[-\/](?:0[1-9]|1[0-2])[-\/](?:0[1-9]|[12]\d|3[01])\b/.exec(sample);
    if (m) return parseInt(m[1], 10);
  }
  return new Date().getFullYear();
}

export function parseAllInputs(
  inputs: LogInput[],
  slowThresholdMs: number,
  referenceYear: number,
  onProgress?: (idx: number, total: number, fileName: string) => void,
): { records: LogRecord[]; files: ParsedFileSummary[]; totalRawLines: number } {
  const allRecords: LogRecord[] = [];
  const files: ParsedFileSummary[] = [];
  let totalRawLines = 0;
  let seq = 1;
  const nextId = () => seq++;

  for (let fi = 0; fi < inputs.length; fi++) {
    const input = inputs[fi];
    onProgress?.(fi, inputs.length, input.fileName);
    const lines = splitLinesFast(input.content);
    totalRawLines += lines.length;

    const detected = detectSource(input.fileName, lines);
    const override = input.sourceHint && input.sourceHint !== 'auto' ? input.sourceHint : null;
    const source: LogSourceType = override ?? detected;

    let parsed: LogRecord[];
    switch (source) {
      case 'nginx':
        parsed = parseNginxLines(lines, fi, input.fileName, nextId, slowThresholdMs, referenceYear);
        break;
      case 'caddy':
        parsed = parseCaddyLines(lines, fi, input.fileName, nextId, slowThresholdMs, referenceYear);
        break;
      case 'postgres':
        parsed = parsePostgresLines(lines, fi, input.fileName, nextId, slowThresholdMs, referenceYear);
        break;
      case 'java':
        parsed = parseJavaLines(lines, fi, input.fileName, nextId, slowThresholdMs, referenceYear);
        break;
      case 'go':
        parsed = parseGoLines(lines, fi, input.fileName, nextId, slowThresholdMs, referenceYear);
        break;
      case 'logcat':
        parsed = parseLogcatLines(lines, fi, input.fileName, nextId, slowThresholdMs, referenceYear);
        break;
      default:
        parsed = parseGenericLines(lines, fi, input.fileName, nextId, slowThresholdMs, referenceYear);
        break;
    }

    let errorCount = 0;
    let latencyCount = 0;
    for (let j = 0; j < parsed.length; j++) {
      const r = parsed[j];
      if (r.isError) errorCount++;
      if (r.latencyMs !== null) latencyCount++;
      allRecords.push(r);
    }

    files.push({
      fileIndex: fi,
      fileName: input.fileName,
      detectedSource: detected,
      sourceOverride: override,
      rawLines: lines.length,
      recordCount: parsed.length,
      errorCount,
      latencyCount,
      byteSize: input.content.length,
    });
  }

  return { records: allRecords, files, totalRawLines };
}

export { detectSource, normalizeSql, normalizeUrlPath, parseTimestamp, splitLinesFast } from './detect.ts';
