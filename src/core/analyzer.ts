import { clusterErrors, detectCorrelations } from './fingerprint.ts';
import { inferReferenceYear, parseAllInputs } from './parsers/index.ts';
import {
  buildLatencyHistogram,
  buildStatusDistribution,
  buildTimeline,
  buildWaterfallRows,
  computeLatencyStats,
} from './percentiles.ts';
import type {
  AnalysisOptions,
  AnalysisProgress,
  AnalysisResult,
  LogInput,
  LogSourceType,
} from './types.ts';

export function analyzeLogs(
  inputs: LogInput[],
  options: AnalysisOptions = {},
  onProgress?: (progress: AnalysisProgress) => void,
): AnalysisResult {
  const start = performance.now();
  const slowThresholdMs = options.slowThresholdMs ?? 200;
  const timelineBucketCount = options.timelineBuckets ?? 36;
  const waterfallLimit = options.waterfallLimit ?? 25;
  const includeInfoWarnings = options.includeInfoWarnings ?? false;
  const referenceYear = options.referenceYear ?? inferReferenceYear(inputs);

  onProgress?.({
    phase: 'parsing',
    percent: 10,
    detail: `正在解析 ${inputs.length} 个日志文件…`,
  });

  const { records, files, totalRawLines } = parseAllInputs(
    inputs,
    slowThresholdMs,
    referenceYear,
    (idx, total, fileName) => {
      onProgress?.({
        phase: 'parsing',
        percent: 10 + Math.round((idx / Math.max(1, total)) * 45),
        detail: `解析中 (${idx + 1}/${total})：${fileName}`,
      });
    },
  );

  onProgress?.({
    phase: 'aggregating',
    percent: 60,
    detail: `正在计算时间轴与延迟分布（${records.length.toLocaleString()} 条事件）…`,
  });

  const { buckets: timelineBuckets, startMs, endMs } = buildTimeline(records, timelineBucketCount);
  const statusDistribution = buildStatusDistribution(records);

  const allLatencies: number[] = [];
  const sourceCounts: Partial<Record<LogSourceType, number>> = {};
  const sourceErrorCounts: Partial<Record<LogSourceType, number>> = {};
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    sourceCounts[r.source] = (sourceCounts[r.source] ?? 0) + 1;
    if (r.isError) {
      sourceErrorCounts[r.source] = (sourceErrorCounts[r.source] ?? 0) + 1;
    }
    if (r.latencyMs !== null && r.latencyMs >= 0) {
      allLatencies.push(r.latencyMs);
    }
  }

  const latencyStats = computeLatencyStats(allLatencies);
  const latencyHistogram = buildLatencyHistogram(records);
  const waterfallRows = buildWaterfallRows(records, waterfallLimit);

  onProgress?.({
    phase: 'fingerprinting',
    percent: 78,
    detail: '正在执行异常堆栈根因指纹聚类…',
  });

  const { clusters, totalErrors } = clusterErrors(records, timelineBuckets, includeInfoWarnings);
  const correlations = detectCorrelations(timelineBuckets);

  const noiseReductionRatio =
    totalErrors > 0
      ? Math.max(0, Math.round(((totalErrors - clusters.length) / totalErrors) * 1000) / 10)
      : 0;

  const elapsedMs = Math.round((performance.now() - start) * 10) / 10;

  onProgress?.({
    phase: 'done',
    percent: 100,
    detail: `完成：${clusters.length} 类根因（${elapsedMs}ms）`,
  });

  return {
    files,
    totalRawLines,
    totalRecords: records.length,
    totalErrors,
    clusterCount: clusters.length,
    noiseReductionRatio,
    timeRange: { startMs, endMs },
    sourceCounts,
    sourceErrorCounts,
    records,
    clusters,
    statusDistribution,
    latencyStats,
    latencyHistogram,
    waterfallRows,
    timelineBuckets,
    correlations,
    slowThresholdMs,
    elapsedMs,
  };
}
