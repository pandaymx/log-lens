export type LogSourceType =
  | 'nginx'
  | 'caddy'
  | 'postgres'
  | 'java'
  | 'go'
  | 'logcat'
  | 'generic';

export type LogLevel =
  | 'FATAL'
  | 'ERROR'
  | 'WARN'
  | 'INFO'
  | 'DEBUG'
  | 'TRACE'
  | 'UNKNOWN';

export type LatencyBucketLabel =
  | '<10ms'
  | '10-50ms'
  | '50-100ms'
  | '100-250ms'
  | '250-500ms'
  | '500ms-1s'
  | '1-3s'
  | '3-10s'
  | '>10s';

export interface LogInput {
  fileName: string;
  content: string;
  sourceHint?: LogSourceType | 'auto';
}

export interface LogRecord {
  id: number;
  fileIndex: number;
  fileName: string;
  lineStart: number;
  lineEnd: number;
  source: LogSourceType;
  timestampMs: number | null;
  rawTimestamp: string;
  level: LogLevel;
  statusCode: number | null;
  latencyMs: number | null;
  upstreamLatencyMs: number | null;
  method: string;
  path: string;
  normalizedPath: string;
  sqlTemplate: string;
  dbName: string;
  dbUser: string;
  service: string;
  thread: string;
  pid: string;
  exceptionType: string;
  message: string;
  stackFrames: string[];
  raw: string;
  isError: boolean;
  fingerprintId: string;
}

export interface LatencyStats {
  count: number;
  min: number;
  p50: number;
  p90: number;
  p95: number;
  p99: number;
  max: number;
  avg: number;
}

export interface LatencyHistogramBucket {
  label: LatencyBucketLabel;
  minMs: number;
  maxMs: number;
  count: number;
  errorCount: number;
}

export interface RootCauseCluster {
  id: string;
  signature: string;
  title: string;
  source: LogSourceType;
  sources: LogSourceType[];
  level: LogLevel;
  exceptionType: string;
  count: number;
  errorShare: number;
  firstSeenMs: number | null;
  lastSeenMs: number | null;
  severityScore: number;
  statusCodes: Record<string, number>;
  latencyStats: LatencyStats | null;
  sparkline: number[];
  topFrames: string[];
  sampleMessage: string;
  sampleIds: number[];
  diagnosticHint: string;
  category: string;
}

export interface WaterfallRow {
  key: string;
  label: string;
  source: LogSourceType;
  count: number;
  errorCount: number;
  errorRate: number;
  stats: LatencyStats;
}

export interface StatusDistribution {
  total: number;
  classes: {
    '2xx': number;
    '3xx': number;
    '4xx': number;
    '5xx': number;
    other: number;
  };
  codes: Array<{ code: number; count: number }>;
}

export interface TimelineBucket {
  startMs: number;
  endMs: number;
  total: number;
  errors: number;
  bySource: Partial<Record<LogSourceType, number>>;
  errorsBySource: Partial<Record<LogSourceType, number>>;
  p50: number | null;
  p95: number | null;
  p99: number | null;
}

export interface CorrelationInsight {
  id: string;
  windowStartMs: number;
  windowEndMs: number;
  sources: LogSourceType[];
  totalErrors: number;
  sourceErrors: Partial<Record<LogSourceType, number>>;
  headline: string;
  detail: string;
}

export interface RedactionConfig {
  ips: boolean;
  phones: boolean;
  emails: boolean;
  idCards: boolean;
  tokens: boolean;
  secrets: boolean;
  internalDomains: boolean;
  pseudonymize: boolean;
}

export type RedactionType =
  | 'ip'
  | 'phone'
  | 'email'
  | 'idCard'
  | 'token'
  | 'secret'
  | 'internalDomain';

export interface RedactionSpan {
  start: number;
  end: number;
  type: RedactionType;
  replacement: string;
}

export interface RedactionResult {
  text: string;
  totalRedactions: number;
  countsByType: Record<RedactionType, number>;
  spans: RedactionSpan[];
}

export interface ParsedFileSummary {
  fileIndex: number;
  fileName: string;
  detectedSource: LogSourceType;
  sourceOverride: LogSourceType | null;
  rawLines: number;
  recordCount: number;
  errorCount: number;
  latencyCount: number;
  byteSize: number;
}

export interface AnalysisOptions {
  slowThresholdMs?: number;
  timelineBuckets?: number;
  waterfallLimit?: number;
  includeInfoWarnings?: boolean;
  referenceYear?: number;
}

export interface AnalysisProgress {
  phase: 'parsing' | 'fingerprinting' | 'aggregating' | 'done';
  percent: number;
  detail: string;
}

export interface AnalysisResult {
  files: ParsedFileSummary[];
  totalRawLines: number;
  totalRecords: number;
  totalErrors: number;
  clusterCount: number;
  noiseReductionRatio: number;
  timeRange: { startMs: number | null; endMs: number | null };
  sourceCounts: Partial<Record<LogSourceType, number>>;
  sourceErrorCounts: Partial<Record<LogSourceType, number>>;
  records: LogRecord[];
  clusters: RootCauseCluster[];
  statusDistribution: StatusDistribution;
  latencyStats: LatencyStats | null;
  latencyHistogram: LatencyHistogramBucket[];
  waterfallRows: WaterfallRow[];
  timelineBuckets: TimelineBucket[];
  correlations: CorrelationInsight[];
  slowThresholdMs: number;
  elapsedMs: number;
}

export const DEFAULT_REDACTION_CONFIG: RedactionConfig = {
  ips: true,
  phones: true,
  emails: true,
  idCards: true,
  tokens: true,
  secrets: true,
  internalDomains: false,
  pseudonymize: true,
};

export const SOURCE_META: Record<
  LogSourceType,
  { label: string; short: string; color: string }
> = {
  nginx: { label: 'Nginx', short: 'NGX', color: '#22c55e' },
  caddy: { label: 'Caddy', short: 'CDY', color: '#14b8a6' },
  postgres: { label: 'PostgreSQL', short: 'PG', color: '#3b82f6' },
  java: { label: 'Java / Spring', short: 'JVM', color: '#f59e0b' },
  go: { label: 'Go 容器', short: 'GO', color: '#06b6d4' },
  logcat: { label: 'Android Logcat', short: 'AND', color: '#a855f7' },
  generic: { label: '通用日志', short: 'GEN', color: '#94a3b8' },
};
