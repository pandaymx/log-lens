import { describe, expect, test } from 'bun:test';
import { analyzeLogs } from '../src/core/analyzer.ts';
import { redactText } from '../src/core/redactor.ts';
import { generateMarkdownSummary } from '../src/core/summary.ts';
import { DEFAULT_REDACTION_CONFIG } from '../src/core/types.ts';
import { generateCascadeIncidentSample } from '../src/samples/generator.ts';

describe('redaction engine and summary generation', () => {
  test('redacts IPs, phones, emails, ID cards, JWTs, API keys, and DSN passwords consistently', () => {
    const sample = [
      'client=203.0.113.42 retry=203.0.113.42 other=198.51.100.7',
      'phone=13912345678 email=alice@example.org id=110101199001011234',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMDAyMzQifQ.sig_demo_123456',
      'apiKey=LTAI5tDemoFakeKey9928172635 dsn=postgresql://admin:SuperSecretPass9@198.51.100.8:5432/prod',
    ].join('\n');

    const res = redactText(sample, DEFAULT_REDACTION_CONFIG);
    expect(res.totalRedactions).toBeGreaterThanOrEqual(8);
    expect(res.text).not.toContain('203.0.113.42');
    expect(res.text).not.toContain('198.51.100.7');
    expect(res.text).not.toContain('13912345678');
    expect(res.text).not.toContain('alice@example.org');
    expect(res.text).not.toContain('110101199001011234');
    expect(res.text).not.toContain('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9');
    expect(res.text).not.toContain('LTAI5tDemoFakeKey9928172635');
    expect(res.text).not.toContain('SuperSecretPass9');
    // Consistent pseudonymization keeps repeated IP mapped to same placeholder
    const ipMatches = res.text.match(/\[IP#1\]/g) ?? [];
    expect(ipMatches.length).toBeGreaterThanOrEqual(2);
  });

  test('generates clean redacted Markdown summary from cascade incident sample', () => {
    const result = analyzeLogs(generateCascadeIncidentSample());
    const { markdown, totalRedactions } = generateMarkdownSummary(result, DEFAULT_REDACTION_CONFIG, 10);

    expect(totalRedactions).toBeGreaterThan(0);
    expect(markdown).toContain('log-lens 离线故障诊断与根因脱敏摘要');
    expect(markdown).toContain('HTTP 状态码分布');
    expect(markdown).toContain('全局延迟分位');
    expect(markdown).toContain('跨源级联时间关联线索');
    expect(markdown).not.toContain('DemoPass#2026!');
    expect(markdown).not.toContain('LTAI5tDemoFakeKey9928172635');
    expect(markdown).not.toContain('13912345678');
    expect(markdown).not.toContain('110101199001011234');
    expect(markdown).not.toContain('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9');
  });
});
