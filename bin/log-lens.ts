import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { analyzeLogs } from '../src/core/analyzer.ts';
import { generateMarkdownSummary, generateRedactedJson } from '../src/core/summary.ts';
import { DEFAULT_REDACTION_CONFIG, type LogInput } from '../src/core/types.ts';
import { generateCascadeIncidentSample, generateStressTest50k } from '../src/samples/generator.ts';

function printHelp() {
  console.log(`log-lens — 多源日志根因指纹聚类离线诊断 CLI

用法:
  bun bin/log-lens.ts [选项] <file1> [file2 ...]
  cat app.log | bun bin/log-lens.ts --md

选项:
  --demo              使用内置 6 源级联故障演练日志包
  --stress            使用内置 50,000 行压测日志包
  --md                输出脱敏 Markdown 诊断摘要（默认）
  --json              输出脱敏 JSON 报告
  --top <N>           仅展示 Top N 根因聚类（默认 10）
  --slow-ms <ms>      慢请求/慢 SQL 判定阈值（默认 200）
  --no-pseudonymize   关闭一致性假名化，统一替换为 [REDACTED_*]
  -h, --help          显示帮助信息
`);
}

async function main() {
  const args = process.argv.slice(2);
  let format: 'md' | 'json' = 'md';
  let topN = 10;
  let slowThresholdMs = 200;
  let demo = false;
  let stress = false;
  let pseudonymize = true;
  const files: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-h' || a === '--help') {
      printHelp();
      process.exit(0);
    } else if (a === '--demo') demo = true;
    else if (a === '--stress') stress = true;
    else if (a === '--json') format = 'json';
    else if (a === '--md') format = 'md';
    else if (a === '--no-pseudonymize') pseudonymize = false;
    else if (a === '--top' && args[i + 1]) topN = Math.max(1, parseInt(args[++i], 10) || 10);
    else if (a === '--slow-ms' && args[i + 1]) slowThresholdMs = Math.max(10, parseInt(args[++i], 10) || 200);
    else if (!a.startsWith('-')) files.push(a);
  }

  let inputs: LogInput[] = [];
  if (stress) {
    inputs = generateStressTest50k();
  } else if (demo) {
    inputs = generateCascadeIncidentSample();
  } else if (files.length > 0) {
    inputs = files.map((f) => ({
      fileName: basename(f),
      content: readFileSync(f, 'utf8'),
      sourceHint: 'auto',
    }));
  } else if (!process.stdin.isTTY) {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) {
      chunks.push(Buffer.from(chunk));
    }
    const text = Buffer.concat(chunks).toString('utf8');
    if (text.trim()) {
      inputs = [{ fileName: 'stdin.log', content: text, sourceHint: 'auto' }];
    }
  }

  if (inputs.length === 0) {
    printHelp();
    process.exit(1);
  }

  const result = analyzeLogs(inputs, { slowThresholdMs });
  const redConfig = { ...DEFAULT_REDACTION_CONFIG, pseudonymize };

  if (format === 'json') {
    console.log(generateRedactedJson(result, redConfig, topN));
  } else {
    const { markdown } = generateMarkdownSummary(result, redConfig, topN);
    console.log(markdown);
  }
}

main().catch((err) => {
  console.error('log-lens 执行失败:', err);
  process.exit(1);
});
