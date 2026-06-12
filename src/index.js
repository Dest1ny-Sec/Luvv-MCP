#!/usr/bin/env node
// Luvv-MCP v2 — 前端安全分析引擎
// 7,183 条嗅探规则 + 11,596 条指纹规则 + 60+ 条泄露规则
// SSRF 防护 · ReDoS 超时保护 · SourceMap 解析 · 浏览器生命周期管理

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

import { analyzeSource, aggregateReport } from './engines/leak.js';
import { analyzeSniffSignals, getSniffCache, setSniffCache } from './engines/sniff.js';
import { fingerprintResponse } from './engines/fingerprint.js';
import {
  collectAssets, collectSources, collectSniffSignals, fetchHttpResponse, closeBrowser, getFaviconHash
} from './collectors/playwright.js';

// ─── 工具定义 ─────────────────────────────────────────────

const SEVERITY_LEVELS = ['critical', 'high', 'medium', 'low', 'info'];
const MAX_SOURCE_SIZE = 10 * 1024 * 1024;  // 10MB per-source 上限，防止 OOM
const MAX_JSON_SIZE = 4 * 1024 * 1024;     // 4MB JSON 输出上限

const TOOLS = [
  {
    name: 'luvv_site_sniff',
    description: '识别目标网站的技术栈。基于 173 条规则 + 多证据评分引擎，覆盖 CMS、框架、JS 库、Web 服务器、CDN、安全头、统计工具、支付组件等。',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: '目标页面 URL' }
      },
      required: ['url']
    }
  },
  {
    name: 'luvv_leak_scan',
    description: '扫描源码中的敏感信息泄露。60+ 条规则覆盖：云密钥(AWS/阿里云/腾讯云)、平台Token(GitHub/GitLab/Slack/Discord)、Webhook(企业微信/钉钉/飞书)、数据库连接串、PEM私钥、JWT、身份证/手机号/银行卡/PII、弱加密算法、硬编码密码。支持 URL 或直接传源码。',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: '目标页面 URL（自动采集页面 JS 源码）' },
        source: { type: 'string', description: '直接提供 JS/HTML 源码（与 url 二选一）' },
        severity_filter: { type: 'string', enum: [...SEVERITY_LEVELS, 'all'], description: '最低严重度过滤，默认 all' }
      }
    }
  },
  {
    name: 'luvv_vuln_audit',
    description: '审计前端源码安全风险：暴露的管理API端点、敏感路由、硬编码凭证、加密问题、PII泄露、打包器/框架检测、文件暴露（SourceMap/debug模式/console残留）。',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: '目标页面 URL' },
        source: { type: 'string', description: '或直接提供 JS 源码' }
      }
    }
  },
  {
    name: 'luvv_fingerprint_scan',
    description: '识别服务器的产品指纹。基于 100 条规则（来自 EHole 体系），分析 HTTP 响应头、Body、Title、Favicon Hash 等维度，识别 Web 服务器/CMS/中间件/框架/OA系统/网络设备。',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: '目标 URL' }
      },
      required: ['url']
    }
  },
  {
    name: 'luvv_collect_assets',
    description: '采集页面代码资源：外链JS、内联脚本、SourceMap。自动发现 SourceMap 并解析还原原始源码。跨域资源尽力获取。',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: '目标页面 URL' },
        include_content: { type: 'boolean', description: '是否获取源码内容，默认 true' }
      },
      required: ['url']
    }
  }
];

// ─── 错误工具 ────────────────────────────────────────────

function ok(data) {
  let text = JSON.stringify(data, null, 2);
  if (text.length > MAX_JSON_SIZE) {
    // 截断 + 标记
    text = text.slice(0, MAX_JSON_SIZE) + `\n\n/* 输出被截断。原始 ${(text.length / 1024 / 1024).toFixed(1)}MB，已截取前 ${MAX_JSON_SIZE / 1024 / 1024}MB。缩小扫描范围或使用 severity_filter 过滤。 */`;
  }
  return { content: [{ type: 'text', text }] };
}

function err(message, details = null) {
  const payload = { error: message };
  if (details) payload.details = details;
  return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], isError: true };
}

function filterBySeverity(findings, level) {
  if (level === 'all' || !level) return findings;
  const minIdx = SEVERITY_LEVELS.indexOf(level);
  return findings.filter(f => SEVERITY_LEVELS.indexOf(f.severity) <= minIdx);
}

// ─── Server ──────────────────────────────────────────────

const server = new Server(
  { name: 'luvv-mcp', version: '2.0.0' },
  { capabilities: { tools: {} } }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  const url = args?.url ? String(args.url).trim() : '';
  const source = args?.source ? String(args.source) : '';
  const severityFilter = args?.severity_filter || 'all';

  // 输入大小校验
  if (source.length > MAX_SOURCE_SIZE) {
    return err(`源码过大: ${(source.length / 1024 / 1024).toFixed(1)}MB，上限 ${MAX_SOURCE_SIZE / 1024 / 1024}MB`);
  }

  try {
    switch (name) {

      // ── 站点嗅探 ──────────────────────────
      case 'luvv_site_sniff': {
        if (!url) return err('缺少 url 参数');

        // 缓存 key: origin + pathname（去 query string）
        let cacheKey = url;
        try { const u = new URL(url); cacheKey = u.origin + u.pathname; } catch {}

        const cached = getSniffCache(cacheKey);
        if (cached) {
          return ok({ url, cached: true, ...cached });
        }

        const signals = await collectSniffSignals(url);
        const findings = analyzeSniffSignals(signals);

        const result = {
          url,
          title: signals.title,
          technologies: findings,
          summary: {
            total: findings.length,
            categories: [...new Set(findings.map(f => f.category))],
            high_confidence: findings.filter(f => f.score >= 90),
            medium_confidence: findings.filter(f => f.score >= 75 && f.score < 90),
            weak_signals: findings.filter(f => f.score < 75)
          },
          security_headers: ['content-security-policy', 'strict-transport-security', 'x-frame-options',
            'x-content-type-options', 'referrer-policy', 'permissions-policy', 'x-xss-protection'
          ].filter(h => signals.headers?.[h]).map(h => ({ name: h, value: signals.headers[h] })),
          cookies: Object.keys(signals.cookies || {}),
          meta: Object.keys(signals.meta || {}),
          runtime_globals: Object.keys(signals.globals || {}).filter(k => signals.globals[k] !== undefined)
        };

        setSniffCache(cacheKey, result);
        return ok(result);
      }

      // ── 泄露扫描 ──────────────────────────
      case 'luvv_leak_scan': {
        let sourceList = [];
        let sourceMapErrors = [];

        if (source) {
          sourceList = [{ file: 'provided-source.js', url: url || '(provided)', content: source, type: 'source' }];
        } else if (url) {
          const collected = await collectSources(url);
          sourceList = collected.sources || [];
          sourceMapErrors = collected.sourceMapErrors || [];
        } else {
          return err('请提供 url 或 source 参数。示例: { "source": "const KEY = \"...\"" } 或 { "url": "https://..." }');
        }

        if (!sourceList.length) return err('未获取到任何源码内容。页面可能为空或所有脚本跨域限制。');

        const results = sourceList.map(s => ({
          file: s.file, url: s.url, type: s.type, size: s.content.length,
          ...analyzeSource(s.content, { file: s.file, url: s.url })
        }));

        const report = aggregateReport(results);

        // 过滤 + 去上下文（减少输出体积）
        const leanFiles = results.map(r => ({
          file: r.file, url: r.url, type: r.type, size: r.size,
          findings: filterBySeverity(r.findings, severityFilter).slice(0, 50).map(f => ({
            ruleId: f.ruleId, ruleName: f.ruleName, severity: f.severity, confidence: f.confidence,
            line: f.line, match: f.match, evidence: f.evidence || undefined,
            description: f.description, recommendation: f.recommendation
          })),
          stats_summary: {
            crypto_libs: r.stats.cryptoLibs, bundlers: r.stats.bundlers,
            frameworks: r.stats.frameworks, obfuscation: r.stats.obfuscation?.map(o => o.name),
            exposures: r.stats.exposures?.map(e => e.name)
          }
        }));

        const anyTimedOut = results.some(r => r.timed_out);
        return ok({
          timed_out: anyTimedOut || undefined,
          scanned_files: sourceList.length,
          total_findings: report.findings,
          risk_level: report.level,
          risk_score: report.score,
          by_severity: report.bySeverity,
          by_confidence: report.byConfidence,
          files: leanFiles,
          aggregated_endpoints: results.flatMap(r => (r.stats.apiEndpoints || [])).slice(0, 100),
          aggregated_routes: results.flatMap(r => (r.stats.routes || []).filter(r => r.sensitive)).slice(0, 50),
          sourcemap_errors: sourceMapErrors.slice(0, 10)
        });
      }

      // ── 漏洞审计 ──────────────────────────
      case 'luvv_vuln_audit': {
        let sourceList = [];
        if (source) {
          sourceList = [{ file: 'provided-source.js', url: url || '(provided)', content: source, type: 'source' }];
        } else if (url) {
          const collected = await collectSources(url);
          sourceList = collected.sources || [];
        }
        if (!sourceList.length) return err('未获取到任何源码内容。');

        const allResults = sourceList.map(s => analyzeSource(s.content, { file: s.file, url: s.url }));
        const report = aggregateReport(allResults);

        // ── 漏洞专项检测（区别于 leak_scan）───
        const allSource = sourceList.map(s => s.content).join('\n');
        const allEndpoints = allResults.flatMap(r => r.stats.apiEndpoints || []);
        const allRoutes = allResults.flatMap(r => r.stats.routes || []);

        // DOM XSS 风险
        const xssRisks = [];
        const xssPatterns = [
          { name: 'innerHTML 赋值', regex: /\.innerHTML\s*=\s*([^;]{10,200})/g, risk: 'DOM XSS — 如果赋值源来自用户输入，可注入任意 HTML/JS' },
          { name: 'document.write', regex: /document\.write\s*\(\s*([^)]{10,200})\s*\)/g, risk: 'document.write — 可被用于注入恶意内容' },
          { name: 'dangerouslySetInnerHTML', regex: /dangerouslySetInnerHTML\s*:\s*\{/g, risk: 'React 绕过 XSS 防护 — 直接设置 HTML 内容' },
          { name: 'eval 执行', regex: /\beval\s*\(\s*([^)]{10,200})\s*\)/g, risk: 'eval 动态执行 — 如果输入可控则为 RCE' },
          { name: 'setTimeout/setInterval 字符串', regex: /(?:setTimeout|setInterval)\s*\(\s*['"`]([^'"`]{5,100})['"`]/g, risk: '字符串参数传入定时器 — 等同于 eval' },
        ];
        for (const p of xssPatterns) {
          p.regex.lastIndex = 0;
          let m, count = 0;
          while ((m = p.regex.exec(allSource)) !== null && count < 10) {
            xssRisks.push({ type: p.name, snippet: m[0].slice(0, 180), risk: p.risk, file: sourceList.find(s => s.content.includes(m[0]))?.file || '' });
            count++;
          }
        }

        // 开放重定向风险
        const redirectRisks = [];
        const redirectPattern = /(?:location\.(?:href|replace|assign)\s*=|window\.open\s*\()\s*([^;]{10,200})/g;
        let rm;
        while ((rm = redirectPattern.exec(allSource)) !== null && redirectRisks.length < 10) {
          if (/(?:redirect|return|callback|url|next|target|goto)/i.test(rm[1])) {
            redirectRisks.push({ type: '开放重定向', snippet: rm[0].slice(0, 180), risk: '如果参数值由 URL query 控制，存在开放重定向风险' });
          }
        }

        // 客户端鉴权风险
        const authRisks = [];
        if (/(?:if\s*\(\s*(?:localStorage|sessionStorage)\.getItem\s*\(\s*['"](?:token|auth|login)['"])\s*\)|isAuthenticated\s*=\s*(?:true|false)/i.test(allSource)) {
          authRisks.push({ type: '客户端鉴权', risk: '检测到前端路由鉴权依赖客户端状态（localStorage/sessionStorage），服务端可能未校验权限。' });
        }
        if (/(?:if\s*\(\s*(?:role|permission)\s*(?:==|===)\s*['"](?:admin|superadmin))/i.test(allSource)) {
          authRisks.push({ type: '角色硬编码', risk: '检测到前端硬编码角色判断，攻击者可能通过修改客户端代码绕过权限检查。' });
        }

        // CSRF 风险
        const csrfRisks = [];
        if (/(?:fetch|axios|ajax|XMLHttpRequest)\s*\([^)]*method\s*:\s*['"](?:POST|PUT|DELETE|PATCH)['"]/i.test(allSource) &&
            !/(?:csrf|xsrf|_token|authenticity_token)/i.test(allSource)) {
          csrfRisks.push({ type: 'CSRF 风险', risk: '检测到 POST/PUT/DELETE 请求但未发现 CSRF Token，服务端可能缺少 CSRF 防护。需人工验证。' });
        }

        // IDOR 风险
        const idorRisks = [];
        const idorPattern = /\b(?:userId|user_id|uid|accountId|orderId|order_id|tenantId|tenant_id|orgId|org_id)\s*[:=]\s*([^,;}\s]{2,50})/gi;
        let im;
        while ((im = idorPattern.exec(allSource)) !== null && idorRisks.length < 10) {
          idorRisks.push({ param: im[0].slice(0, 120), risk: '检测到用户/租户/订单归属参数，如果服务端不校验归属关系，存在越权（IDOR）风险。' });
        }

        // 上传校验风险
        const uploadRisks = [];
        if (/(?:\.files\[0\]|FormData|multipart\/form-data)/i.test(allSource) && !/(?:accept\s*=|allowedTypes|fileType|mimeType)/i.test(allSource)) {
          uploadRisks.push({ type: '上传校验缺失', risk: '检测到文件上传但未发现前端文件类型校验，服务端可能也未校验。需验证是否可上传 webshell。' });
        }

        const vulns = {
          hardcoded_credentials: allResults.flatMap(r => r.findings.filter(f =>
            ['secret', 'hardcode'].includes(f.category) && f.confidence !== 'suspected'
          )).slice(0, 30),
          crypto_issues: allResults.flatMap(r => r.findings.filter(f => f.category === 'crypto-vuln')).slice(0, 20),
          pii_exposure: allResults.flatMap(r => r.findings.filter(f => f.category === 'pii')).slice(0, 20),
          exposed_admin_endpoints: allEndpoints.filter(e =>
            /\/(?:admin|manage|dashboard|system|config|internal|debug|actuator|swagger|openapi)\b/i.test(e.value)
          ).slice(0, 40),
          sensitive_routes: allRoutes.filter(r => r.sensitive).slice(0, 30),

          // 漏洞专项（区别于 leak_scan）
          xss_risks: xssRisks,
          redirect_risks: redirectRisks,
          auth_risks: authRisks,
          csrf_risks: csrfRisks,
          idor_risks: idorRisks,
          upload_risks: uploadRisks,

          frameworks: [...new Set(allResults.flatMap(r => r.stats.frameworks || []))],
          bundlers: [...new Set(allResults.flatMap(r => r.stats.bundlers || []))],
          obfuscation: allResults.flatMap(r => r.stats.obfuscation || []).map(o => ({ name: o.name, severity: o.severity, count: o.count })),
          file_exposures: allResults.flatMap(r => r.stats.exposures || [])
        };

        // ai_actionable 标记：告诉 AI 哪些可验证、哪些需人工
        const actionableSummary = [];
        if (vulns.exposed_admin_endpoints.length) actionableSummary.push({ action: 'safe_api_probe', targets: vulns.exposed_admin_endpoints.slice(0, 5).map(e => e.value), note: '对暴露的管理接口发送 GET/HEAD 请求，验证是否可未授权访问' });
        if (vulns.xss_risks.length) actionableSummary.push({ action: 'xss_verification', note: '构造无害 marker payload 验证 XSS 注入点是否被渲染为 HTML' });
        if (vulns.redirect_risks.length) actionableSummary.push({ action: 'redirect_verification', note: '构造外部 URL 参数验证重定向是否可跳转到第三方域名' });
        if (vulns.hardcoded_credentials.length) actionableSummary.push({ action: 'credential_validation', note: '对发现的硬编码凭证验证有效性（仅限授权测试范围）' });
        if (vulns.idor_risks.length) actionableSummary.push({ action: 'idor_verification', note: '准备两个同权限账号，替换归属参数验证服务端是否校验' });

        const anyTimedOut2 = allResults.some(r => r.timed_out);
        return ok({
          timed_out: anyTimedOut2 || undefined,
          risk_level: report.level,
          risk_score: report.score,
          summary: {
            total_findings: report.findings,
            hardcoded_credentials: vulns.hardcoded_credentials.length,
            xss_risks: xssRisks.length,
            redirect_risks: redirectRisks.length,
            auth_risks: authRisks.length,
            csrf_risks: csrfRisks.length,
            idor_risks: idorRisks.length,
            upload_risks: uploadRisks.length,
            exposed_admin_endpoints: vulns.exposed_admin_endpoints.length,
            sensitive_routes: vulns.sensitive_routes.length,
            frameworks: vulns.frameworks,
            bundlers: vulns.bundlers
          },
          ai_verification_plan: actionableSummary,
          ...vulns
        });
      }

      // ── 指纹扫描 ──────────────────────────
      case 'luvv_fingerprint_scan': {
        if (!url) return err('缺少 url 参数');

        const [response, faviconHash] = await Promise.all([
          fetchHttpResponse(url),
          getFaviconHash(url).catch(() => '')
        ]);

        if (faviconHash) response.faviconHash = faviconHash;

        const findings = fingerprintResponse(response);

        return ok({
          url,
          status: response.status,
          server_header: response.headers?.['server'] || '(未设置)',
          powered_by: response.headers?.['x-powered-by'] || '(未设置)',
          title: response.title,
          content_length: response.length,
          favicon_hash: faviconHash || '(不可用)',
          fingerprints: findings,
          summary: {
            total: findings.length,
            categories: [...new Set(findings.map(f => f.category))],
            high_confidence: findings.filter(f => f.score >= 90),
            medium_confidence: findings.filter(f => f.score >= 75 && f.score < 90)
          },
          security_headers: ['strict-transport-security', 'content-security-policy', 'x-frame-options',
            'x-content-type-options', 'x-xss-protection', 'referrer-policy'
          ].filter(h => response.headers?.[h]).map(h => ({ name: h, value: response.headers[h] }))
        });
      }

      // ── 代码资产采集 ──────────────────────
      case 'luvv_collect_assets': {
        if (!url) return err('缺少 url 参数');
        const includeContent = args?.include_content !== false;
        const data = await collectAssets(url);

        let sources = { sources: [], errors: [] };
        if (includeContent) {
          sources = await collectSources(url);
        }

        return ok({
          url: data.url,
          total_assets: data.assets.length,
          script_count: data.assets.filter(a => a.type === 'script').length,
          inline_script_count: data.assets.filter(a => a.type === 'inline-script').length,
          sourcemap_count: data.assets.filter(a => a.type === 'sourcemap').length,
          assets: data.assets.map(a => ({
            type: a.type, url: a.url, inline: a.inline || false,
            size: a.size || (a.content ? a.content.length : null)
          })),
          sources: sources.sources?.map(s => ({
            file: s.file, url: s.url, type: s.type, size: s.content.length,
            fetch_method: s.fetchMethod || 'unknown',
            preview: s.content.slice(0, 500) + (s.content.length > 500 ? '...' : '')
          })),
          fetch_errors: sources.errors?.slice(0, 20),
          sourcemap_errors: sources.sourceMapErrors?.slice(0, 10)
        });
      }

      default:
        return err(`未知工具: ${name}。可用工具: ${TOOLS.map(t => t.name).join(', ')}`);
    }
  } catch (error) {
    // 简洁的错误信息（不暴露内部路径）
    const msg = error.message || String(error);
    const friendly = msg.includes('Playwright 未安装') ? msg
      : msg.includes('无效的 URL') ? msg
      : msg.includes('不支持的协议') ? msg
      : `操作失败: ${msg.split('\n')[0]}`;
    return err(friendly);
  }
});

// ─── 启动 ───────────────────────────────────────────────

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  process.exit(1);
});

process.on('SIGINT', () => { closeBrowser().catch(() => {}); process.exit(0); });
process.on('SIGTERM', () => { closeBrowser().catch(() => {}); process.exit(0); });
process.on('uncaughtException', (err) => { console.error('[AegisScope] 未捕获异常:', err.message); });
