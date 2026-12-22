# log-lens — 多源日志“根因指纹聚类”离线诊断台

[![License](https://img.shields.io/badge/License-MITNC--1.0-orange.svg)](LICENSE)
[![CI](https://github.com/pandaymx/log-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/pandaymx/log-lens/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Demo-GitHub%20Pages-blue.svg)](https://pandaymx.github.io/log-lens/)
[![Privacy](https://img.shields.io/badge/Privacy-100%25%20Local%20%2F%20Zero%20Upload-brightgreen.svg)](#隐私与安全说明)

**在线体验**：[https://pandaymx.github.io/log-lens/](https://pandaymx.github.io/log-lens/)

纯本地、零外部依赖、数据不出浏览器的多源日志离线诊断工作台。

## 核心能力

- **6 类日志源自动识别与多行堆栈还原**
  - **Nginx**：Combined / Extended（`rt=` / `urt=`）/ JSON Access Log 与 Error Log
  - **Caddy**：v2 JSON 结构化日志与 CLF 回退
  - **PostgreSQL**：慢查询（`duration: ... ms` + SQL 模板归一化）、`ERROR`/`FATAL`/`PANIC` 及多行 `DETAIL:` / `HINT:` / `STATEMENT:` 合并
  - **Java / Spring Boot**：Spring Boot / Logback / Log4j2 / CRI 容器前缀 / Logstash JSON，多行堆栈提取**最深 `Caused by:`** 作为根因
  - **Go 容器**：Zap / Zerolog / Slog JSON、logfmt、Gin HTTP 日志及多行 `panic:` / `goroutine` 调用栈
  - **Android Logcat**：`threadtime` / `brief` 崩溃块聚合、`ANR`、Native `Fatal signal`、OkHttp/Ktor 响应耗时与弱网 DNS 报错
- **根因指纹聚类 & 跨源级联关联**
  - 自动剥离 UUID、IP、时间戳、十六进制指针、数字 ID 与字面量，使用双 32 位 FNV-1a 生成确定性指纹 `FP-XXXXXXXX`
  - 过滤 JDK / Spring / AndroidX / Go Runtime 噪声帧，保留核心业务栈帧
  - 内置常见故障规则提示（HikariCP 连接池耗尽、PG `40P01` 死锁/锁等待/慢查询、Nginx/Caddy `502`/`504`/`499`、Redis 超时、Go Nil Panic / Context Deadline、Android ANR / NPE / DNS 失败）
  - 自动探测多日志源在同一时间窗内的同步异常尖峰
- **状态码与延迟 P50 / P95 / P99 分布瀑布图**
  - 精确线性插值分位计算（Min / P50 / P90 / P95 / P99 / Max / Avg）
  - 交互式 SVG：双轴错误爆发与延迟时间轴、HTTP 状态码分布条、分桶直方图、接口/SQL 维度 P50/P95/P99 瀑布图
  - 支持多文件拖入、`.gz` 浏览器原生解压及 50,000+ 行虚拟滚动检视
- **一键脱敏排障摘要**
  - 支持 IPv4、手机号、邮箱、18 位身份证、JWT / Bearer / Cookie、API Key / 密码 / DSN 凭据与可选内网域名脱敏
  - 支持一致性假名化（`[IP#1]`、`[IP#2]`），保留跨行关联性
  - 一键复制 Markdown 或导出脱敏 `.md` / `.json`

## 快速使用

### 1. 直接双击离线 HTML（零依赖）

```bash
bun run build
# 双击打开 dist/log-lens.html 即可离线使用
```

### 2. 启动本地服务

```bash
bun run dev
# 访问 http://127.0.0.1:5188
```

### 3. CLI 命令行模式

```bash
# 使用内置 6 源级联演练包输出脱敏 Markdown
bun run cli --demo --md

# 分析本地多个真实日志文件
bun run cli nginx.log postgresql.log java.log --top 10 --slow-ms 200 --md

# 导出脱敏 JSON 报告
cat app.log | bun run cli --json > diagnosis.json
```

### 4. 运行测试与压测基准

```bash
bun test
```

## 隐私与安全说明

- `dist/log-lens.html` 为**单文件完全自包含构建**，不包含任何外部 CDN、字体或埋点请求。
- 内置演示数据仅使用 RFC 5737 示例 IP 与占位假凭据用于演示脱敏效果。
