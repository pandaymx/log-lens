import { RedactionSession } from './redactor.ts';
import type { AnalysisResult, RedactionConfig, RedactionType } from './types.ts';
import { SOURCE_META } from './types.ts';

function fmtTime(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return '未知';
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return '-';
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)}s`;
  return `${Math.round(ms * 10) / 10}ms`;
}

const REDACTION_LABELS: Record<RedactionType, string> = {
  ip: 'IP地址',
  phone: '手机号',
  email: '邮箱',
  idCard: '身份证',
  token: 'Token/JWT',
  secret: '密钥/密码',
  internalDomain: '内网域名',
};

export interface SummaryOutput {
  markdown: string;
  totalRedactions: number;
  countsByType: Record<RedactionType, number>;
}

export function generateMarkdownSummary(
  result: AnalysisResult,
  redactionConfig: RedactionConfig,
  topN = 10,
): SummaryOutput {
  const session = new RedactionSession(redactionConfig);
  const red = (s: string) => session.redact(s).text;
  const recordById = new Map(result.records.map((r) => [r.id, r]));

  const lines: string[] = [];
  lines.push(`# log-lens 离线故障诊断与根因脱敏摘要`);
  lines.push('');
  lines.push(`> 生成时间：${fmtTime(Date.now())} · 处理耗时：${result.elapsedMs}ms · 全本地离线分析，原始日志未上传任何外部服务`);
  lines.push('');

  lines.push('## 1. 诊断概览');
  lines.push('');
  lines.push(`- **日志源数量**：${result.files.length} 个文件`);
  lines.push(
    `- **时间范围**：${fmtTime(result.timeRange.startMs)} ～ ${fmtTime(result.timeRange.endMs)}`,
  );
  lines.push(`- **原始行数 / 结构化事件**：${result.totalRawLines.toLocaleString()} 行 / ${result.totalRecords.toLocaleString()} 条`);
  lines.push(
    `- **异常事件 / 根因指纹**：${result.totalErrors.toLocaleString()} 条 → **${result.clusterCount} 类根因**（降噪比 **${result.noiseReductionRatio}%**）`,
  );
  lines.push(`- **慢请求/慢 SQL 判定阈值**：>= ${result.slowThresholdMs}ms`);
  lines.push('');
  lines.push('| 文件名 | 识别源 | 原始行数 | 解析条数 | 异常数 | 含延迟条数 |');
  lines.push('| :--- | :--- | ---: | ---: | ---: | ---: |');
  for (const f of result.files) {
    const src = SOURCE_META[f.sourceOverride ?? f.detectedSource].label;
    lines.push(
      `| ${red(f.fileName)} | ${src} | ${f.rawLines.toLocaleString()} | ${f.recordCount.toLocaleString()} | ${f.errorCount.toLocaleString()} | ${f.latencyCount.toLocaleString()} |`,
    );
  }
  lines.push('');

  // Status & latency
  lines.push('## 2. 状态码与延迟 P50 / P95 / P99 分布');
  lines.push('');
  if (result.statusDistribution.total > 0) {
    const c = result.statusDistribution.classes;
    const tot = result.statusDistribution.total;
    const pct = (n: number) => `${((n / tot) * 100).toFixed(1)}%`;
    lines.push(
      `- **HTTP 状态码分布**（共 ${tot.toLocaleString()} 条）：\`2xx\` ${c['2xx']} (${pct(c['2xx'])}) · \`3xx\` ${c['3xx']} (${pct(c['3xx'])}) · \`4xx\` ${c['4xx']} (${pct(c['4xx'])}) · \`5xx\` **${c['5xx']} (${pct(c['5xx'])})**`,
    );
    const topCodes = result.statusDistribution.codes
      .slice(0, 8)
      .map((item) => `\`${item.code}\`: ${item.count}`)
      .join('，');
    if (topCodes) lines.push(`- **高频状态码**：${topCodes}`);
  } else {
    lines.push('- 未检测到 HTTP 状态码字段。');
  }

  if (result.latencyStats) {
    const ls = result.latencyStats;
    lines.push(
      `- **全局延迟分位**（n=${ls.count.toLocaleString()}）：Min \`${fmtMs(ls.min)}\` · **P50 \`${fmtMs(ls.p50)}\`** · **P95 \`${fmtMs(ls.p95)}\`** · **P99 \`${fmtMs(ls.p99)}\`** · Max \`${fmtMs(ls.max)}\` · Avg \`${fmtMs(ls.avg)}\``,
    );
  }
  lines.push('');

  if (result.waterfallRows.length > 0) {
    lines.push('### Top 慢接口 / 慢 SQL（按 P99 降序）');
    lines.push('');
    lines.push('| 接口 / SQL 模板 | 来源 | 请求数 | 错误率 | P50 | P95 | P99 | Max |');
    lines.push('| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const row of result.waterfallRows.slice(0, 8)) {
      const safeLabel = red(row.label).replace(/\|/g, '\\|');
      lines.push(
        `| \`${safeLabel}\` | ${SOURCE_META[row.source].short} | ${row.count} | ${row.errorRate}% | ${fmtMs(row.stats.p50)} | ${fmtMs(row.stats.p95)} | **${fmtMs(row.stats.p99)}** | ${fmtMs(row.stats.max)} |`,
      );
    }
    lines.push('');
  }

  // Correlations
  if (result.correlations.length > 0) {
    lines.push('## 3. 跨源级联时间关联线索');
    lines.push('');
    for (const cor of result.correlations) {
      lines.push(`- **${cor.headline}**`);
      lines.push(`  - ${cor.detail}`);
    }
    lines.push('');
  }

  // Root cause clusters
  lines.push(`## 4. Top ${Math.min(topN, result.clusters.length)} 根因指纹聚类`);
  lines.push('');
  const topClusters = result.clusters.slice(0, topN);
  if (topClusters.length === 0) {
    lines.push('未检测到符合阈值的异常或慢请求聚类。');
    lines.push('');
  } else {
    topClusters.forEach((c, idx) => {
      const srcNames = c.sources.map((s) => SOURCE_META[s].label).join(', ');
      lines.push(`### ${idx + 1}. \`${c.id}\` [${c.category}] ${red(c.title)}`);
      lines.push('');
      lines.push(
        `- **来源**：${srcNames} | **级别**：\`${c.level}\` | **频次**：**${c.count}** 次（占异常 ${c.errorShare}%） | **延迟 P99**：${c.latencyStats ? `\`${fmtMs(c.latencyStats.p99)}\`` : '—'}`,
      );
      lines.push(
        `- **时间窗**：${fmtTime(c.firstSeenMs)} ～ ${fmtTime(c.lastSeenMs)}`,
      );
      lines.push(`- **初步排障建议**：${c.diagnosticHint}`);
      if (c.topFrames.length > 0) {
        lines.push(`- **关键栈帧**：${c.topFrames.map((f) => `\`${red(f)}\``).join(' → ')}`);
      }
      const sampleRec = recordById.get(c.sampleIds[0]);
      if (sampleRec) {
        const snippet = red(sampleRec.raw.split('\n').slice(0, 8).join('\n'));
        lines.push('');
        lines.push('```text');
        lines.push(snippet);
        lines.push('```');
      }
      lines.push('');
    });
  }

  // Redaction audit footer
  const totalRedactions = session.getTotal();
  const auditItems = (Object.entries(session.countsByType) as Array<[RedactionType, number]>)
    .filter(([, n]) => n > 0)
    .map(([k, n]) => `${REDACTION_LABELS[k]} ${n} 处`)
    .join('、');

  lines.push('---');
  lines.push('');
  lines.push(
    `**敏感信息脱敏审计**：共脱敏 **${totalRedactions}** 处${auditItems ? `（${auditItems}）` : ''}。${redactionConfig.pseudonymize ? '已启用一致性假名化映射（如 `[IP#1]`），保留排查关联性。' : '已启用统一掩码脱敏。'}`,
  );

  return {
    markdown: lines.join('\n'),
    totalRedactions,
    countsByType: { ...session.countsByType },
  };
}

export function generateRedactedJson(
  result: AnalysisResult,
  redactionConfig: RedactionConfig,
  topN = 20,
): string {
  const session = new RedactionSession(redactionConfig);
  const red = (s: string) => session.redact(s).text;
  const recordById = new Map(result.records.map((r) => [r.id, r]));

  const payload = {
    generatedAt: new Date().toISOString(),
    summary: {
      files: result.files.length,
      totalRawLines: result.totalRawLines,
      totalRecords: result.totalRecords,
      totalErrors: result.totalErrors,
      clusterCount: result.clusterCount,
      noiseReductionRatio: result.noiseReductionRatio,
      slowThresholdMs: result.slowThresholdMs,
      timeRange: result.timeRange,
      statusDistribution: result.statusDistribution,
      latencyStats: result.latencyStats,
    },
    correlations: result.correlations,
    waterfallTop: result.waterfallRows.slice(0, 15).map((r) => ({
      ...r,
      label: red(r.label),
    })),
    clusters: result.clusters.slice(0, topN).map((c) => {
      const sample = recordById.get(c.sampleIds[0]);
      return {
        id: c.id,
        category: c.category,
        title: red(c.title),
        signature: red(c.signature),
        sources: c.sources,
        level: c.level,
        count: c.count,
        errorShare: c.errorShare,
        firstSeenMs: c.firstSeenMs,
        lastSeenMs: c.lastSeenMs,
        statusCodes: c.statusCodes,
        latencyStats: c.latencyStats,
        topFrames: c.topFrames.map(red),
        diagnosticHint: c.diagnosticHint,
        sample: sample ? red(sample.raw.slice(0, 1500)) : null,
      };
    }),
    redactionAudit: {
      totalRedactions: session.getTotal(),
      countsByType: { ...session.countsByType },
      pseudonymized: redactionConfig.pseudonymize,
    },
  };
  return JSON.stringify(payload, null, 2);
}
