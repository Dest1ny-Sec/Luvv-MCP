// AegisScope MCP — 泄露/漏洞扫描引擎
// 从原扩展 scripts/lib/analyzer.js 提取，去除浏览器依赖

import { RULES, META_RULES } from '../rules/leak-rules.js';

const SEVERITY_WEIGHT = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const CONFIDENCE_WEIGHT = { confirmed: 3, likely: 2, suspected: 1 };

// ReDoS / 超时保护
const ANALYSIS_TIMEOUT_MS = 5000;   // 单次 analyzeSource 总超时
const REGEX_SLOW_MS = 100;          // 单条正则超过此时间则跳过

function getLineCol(source, index) {
  let line = 1, col = 1;
  for (let i = 0; i < index && i < source.length; i++) {
    if (source.charCodeAt(i) === 10) { line++; col = 1; } else { col++; }
  }
  return { line, col };
}

function getContext(source, start, end, pad = 80) {
  const from = Math.max(0, start - pad);
  const to = Math.min(source.length, end + pad);
  return {
    before: source.slice(from, start),
    match: source.slice(start, end),
    after: source.slice(end, to)
  };
}

function dedupeKey(rule, value, line) {
  return `${rule.id}::${String(value).slice(0, 80)}::${line}`;
}

function bumpMap(map, value, extra = {}) {
  const key = String(value || '').trim();
  if (!key) return;
  const cur = map.get(key) || { value: key, count: 0, ...extra };
  cur.count++;
  map.set(key, cur);
}

function isLikelyEndpoint(value) {
  const v = String(value || '').trim();
  if (v.length < 2 || v.length > 260) return false;
  if (/\.(?:png|jpe?g|gif|webp|svg|css|woff2?|ttf|eot|ico|mp4|webm|mp3|wav)(?:[?#]|$)/i.test(v)) return false;
  if (/^(?:javascript:|mailto:|tel:|data:|blob:)/i.test(v)) return false;
  if (/^(?:https?:)?\/\//i.test(v)) return true;
  if (/^\/(?:api|admin|auth|user|v\d+|graphql|oauth|pay|order|upload|download|internal|openapi|gateway|captcha|login|logout|system|config)\b/i.test(v)) return true;
  return false;
}

function isLikelyRoute(value) {
  const v = String(value || '').trim();
  if (!v || v.length > 140) return false;
  if (/^(?:https?:)?\/\//i.test(v)) return false;
  if (!/^\/[A-Za-z0-9_:@*?/-]*$/.test(v)) return false;
  if (/\.(?:js|css|png|jpe?g|gif|webp|svg|ico|map|woff2?)$/i.test(v)) return false;
  return true;
}

function checkContextRequire(rule, source, offset, len) {
  if (!rule.contextRequire) return true;
  const w = rule.contextWindow || 240;
  const seg = source.slice(Math.max(0, offset - w), Math.min(source.length, offset + len + w));
  return rule.contextRequire.test(seg);
}

function checkContextDeny(rule, source, offset, len) {
  if (!rule.contextDeny) return false;
  const w = rule.contextWindow || 240;
  const seg = source.slice(Math.max(0, offset - w), Math.min(source.length, offset + len + w));
  return rule.contextDeny.test(seg);
}

function collectCodeAssetMeta(source) {
  const apiEndpoints = new Map();
  const routes = new Map();
  const frameworks = new Set();
  const moduleHints = new Map();

  const addApi = (value, name) => { if (isLikelyEndpoint(value)) bumpMap(apiEndpoints, value, { name }); };
  const addRoute = (value, name) => {
    if (isLikelyRoute(value)) bumpMap(routes, value, {
      name,
      sensitive: /\/(?:admin|manage|dashboard|system|config|setting|permission|role|user|account|secret|token|debug|internal)\b/i.test(value)
    });
  };

  const endpointPatterns = [
    { name: 'fetch/open', regex: /\b(?:fetch|open|new\s+Request)\s*\(\s*["'`]([^"'`]{2,260})["'`]/g },
    { name: 'axios/request', regex: /\b(?:axios|request|http|service|client|api)\s*\.\s*(?:get|post|put|patch|delete|head|options|request)\s*\(\s*["'`]([^"'`]{2,260})["'`]/gi },
    { name: 'baseURL', regex: /\b(?:baseURL|apiBase|baseApi|uploadUrl|downloadUrl|gatewayUrl)\s*[:=]\s*["'`]([^"'`]{2,260})["'`]/gi },
    { name: 'config endpoint', regex: /\b(?:url|path|endpoint|api|action)\s*:\s*["'`]([^"'`]{2,260})["'`]/gi },
    { name: 'jquery ajax', regex: /\$\.(?:ajax|get|post|getJSON)\s*\(\s*(?:\{[\s\S]{0,700}?\burl\s*:\s*)?["'`]([^"'`]{2,260})["'`]/gi }
  ];
  for (const { name, regex } of endpointPatterns) {
    regex.lastIndex = 0;
    let m, count = 0;
    while ((m = regex.exec(source)) !== null && ++count < 300) addApi(m[1], name);
  }

  const routePatterns = [
    { name: 'vue/react route path', regex: /\bpath\s*:\s*["'`]([^"'`]{1,140})["'`]/g },
    { name: 'router addRoute', regex: /\b(?:addRoute|push|replace)\s*\(\s*["'`]([^"'`]{1,140})["'`]/g }
  ];
  for (const { name, regex } of routePatterns) {
    regex.lastIndex = 0;
    let m, count = 0;
    while ((m = regex.exec(source)) !== null && ++count < 200) addRoute(m[1], name);
  }

  const frameworkPatterns = [
    ['Vue', /\b(?:createApp|new\s+Vue|VueRouter|vue-router|__VUE_DEVTOOLS_GLOBAL_HOOK__)\b/],
    ['React', /\b(?:React\.createElement|createRoot|useEffect|jsx-runtime)\b/],
    ['Angular', /\b(?:ngVersion|ɵɵdefineComponent|platformBrowserDynamic)\b/],
    ['Axios', /\baxios(?:\.create|\s*\(|\.(?:get|post|request))\b/],
    ['jQuery', /\bjQuery\b|\$\.(?:ajax|get|post)\s*\(/],
    ['Ant Design', /\b(?:antd|ant-design|ant-btn)\b/],
    ['Element UI', /\b(?:el-button|ElMessage|element-ui)\b/]
  ];
  for (const [name, regex] of frameworkPatterns) {
    regex.lastIndex = 0;
    if (regex.test(source)) frameworks.add(name);
  }

  return {
    apiEndpoints: Array.from(apiEndpoints.values()).sort((a, b) => b.count - a.count).slice(0, 300),
    routes: Array.from(routes.values()).sort((a, b) => Number(b.sensitive) - Number(a.sensitive) || b.count - a.count).slice(0, 200),
    frameworks: Array.from(frameworks),
    moduleHints: Array.from(moduleHints.values()).sort((a, b) => b.count - a.count).slice(0, 200)
  };
}

/**
 * 分析单段源码 — 核心引擎
 * @param {string} source — JS/HTML 源码
 * @param {object} meta — 附加元信息 (file, url 等)
 * @returns {{ findings: Array, stats: object }}
 */
export function analyzeSource(source, meta = {}) {
  if (!source || typeof source !== 'string') return emptyResult();

  const startTime = performance.now();
  const checkTimeout = () => { if (performance.now() - startTime > ANALYSIS_TIMEOUT_MS) throw new Error('TIMEOUT'); };

  const findings = [];
  const seen = new Set();
  const stats = {
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    byConfidence: { confirmed: 0, likely: 0, suspected: 0 },
    byCategory: {}
  };
  let timedOut = false;

  for (const rule of RULES) {
    if (timedOut) break;
    const re = rule.regex;
    if (!re) continue;
    re.lastIndex = 0;

    const ruleStart = performance.now();
    let m, perRule = 0;
    try {
      while ((m = re.exec(source)) !== null && perRule < 200) {
        // 每条正则首次匹配超过 100ms 的跳过
        if (perRule === 0 && performance.now() - ruleStart > REGEX_SLOW_MS) break;
        // 总超时检查
        if (perRule % 20 === 0) checkTimeout();
      if (m.index === re.lastIndex) re.lastIndex++;
      const matched = m[0];
      const captured = m[1] !== undefined ? m[1] : matched;
      const start = m.index;
      const end = start + matched.length;

      if (!checkContextRequire(rule, source, start, matched.length)) continue;
      if (checkContextDeny(rule, source, start, matched.length)) continue;

      let severity = rule.severity || 'info';
      let confidence = rule.confidence || 'suspected';
      let evidence = '';
      if (typeof rule.validate === 'function') {
        let v;
        try { v = rule.validate({ match: matched, captured, source, offset: start }); }
        catch { v = { drop: true }; }
        if (v && v.drop) continue;
        if (v) {
          if (v.severity) severity = v.severity;
          if (v.confidence) confidence = v.confidence;
          if (v.evidence) evidence = v.evidence;
        }
      }

      const { line, col } = getLineCol(source, start);
      const key = dedupeKey(rule, captured, line);
      if (seen.has(key)) continue;
      seen.add(key);

      const ctx = getContext(source, start, end);
      findings.push({
        ruleId: rule.id,
        ruleName: rule.name,
        category: rule.category,
        severity,
        confidence,
        evidence,
        line, col, offset: start,
        match: matched.length > 240 ? matched.slice(0, 240) + '…' : matched,
        captured: String(captured).length > 240 ? String(captured).slice(0, 240) + '…' : captured,
        context: ctx,
        description: rule.description || '',
        exploit: rule.exploit || '',
        recommendation: rule.recommendation || '',
        meta
      });

        stats.bySeverity[severity] = (stats.bySeverity[severity] || 0) + 1;
        stats.byConfidence[confidence] = (stats.byConfidence[confidence] || 0) + 1;
        stats.byCategory[rule.category] = (stats.byCategory[rule.category] || 0) + 1;
        perRule++;
      }
    } catch (err) {
      if (err.message === 'TIMEOUT') { timedOut = true; break; }
      throw err;
    }
  }

  // 元信息扫描
  const cryptoLibs = new Set();
  const cryptoAlgos = new Set();
  const decryptions = new Map();
  const bundlers = new Set();
  const frameworks = new Set();
  const obfuscation = [];
  const apiEndpoints = new Map();
  const routes = new Map();
  const exposures = [];

  for (const lib of META_RULES.cryptoLibs) {
    lib.regex.lastIndex = 0;
    if (lib.regex.test(source)) cryptoLibs.add(lib.name);
  }
  for (const al of META_RULES.cryptoAlgos) {
    al.regex.lastIndex = 0;
    if (al.regex.test(source)) {
      cryptoAlgos.add(al.name);
      if (al.decrypt) decryptions.set(al.name, { name: al.name, family: al.family || '', decrypt: al.decrypt });
    }
  }
  for (const b of META_RULES.bundlers) {
    b.regex.lastIndex = 0;
    if (b.regex.test(source)) bundlers.add(b.name);
  }
  for (const ob of META_RULES.obfuscators) {
    const re2 = new RegExp(ob.regex.source, ob.regex.flags + (ob.regex.flags.includes('g') ? '' : 'g'));
    let count = 0, m3;
    while ((m3 = re2.exec(source)) !== null && count < 50) {
      if (m3.index === re2.lastIndex) re2.lastIndex++;
      count++;
    }
    if (count > 0) obfuscation.push({ name: ob.name, severity: ob.severity, count });
  }
  for (const ex of META_RULES.exposures) {
    const re2 = new RegExp(ex.regex.source, ex.regex.flags + (ex.regex.flags.includes('g') ? '' : 'g'));
    let count = 0, m2;
    while ((m2 = re2.exec(source)) !== null && count < 50) {
      if (m2.index === re2.lastIndex) re2.lastIndex++;
      count++;
    }
    if (count > 0) exposures.push({ name: ex.name, severity: ex.severity, count });
  }

  // 代码资产元信息
  const richMeta = collectCodeAssetMeta(source);
  richMeta.frameworks.forEach((x) => frameworks.add(x));

  // 排序
  findings.sort((a, b) => {
    const ds = SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity];
    if (ds !== 0) return ds;
    const dc = CONFIDENCE_WEIGHT[b.confidence] - CONFIDENCE_WEIGHT[a.confidence];
    if (dc !== 0) return dc;
    return a.line - b.line;
  });

  return {
    timed_out: timedOut,
    findings,
    stats: {
      ...stats,
      cryptoLibs: Array.from(cryptoLibs),
      cryptoAlgos: Array.from(cryptoAlgos),
      decryptions: Array.from(decryptions.values()),
      bundlers: Array.from(bundlers),
      frameworks: Array.from(frameworks),
      obfuscation,
      apiEndpoints: richMeta.apiEndpoints,
      routes: richMeta.routes,
      moduleHints: richMeta.moduleHints,
      exposures
    }
  };
}

function emptyResult() {
  return {
    timed_out: false,
    findings: [],
    stats: {
      bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      byConfidence: { confirmed: 0, likely: 0, suspected: 0 },
      byCategory: {},
      cryptoLibs: [], cryptoAlgos: [], decryptions: [], bundlers: [], frameworks: [],
      obfuscation: [], apiEndpoints: [], routes: [], moduleHints: [], exposures: []
    }
  };
}

/**
 * 汇总多文件结果
 */
export function aggregateReport(perFile) {
  const total = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const conf = { confirmed: 0, likely: 0, suspected: 0 };
  let findings = 0, actionableScore = 0;

  for (const f of perFile) {
    findings += f.findings.length;
    for (const fi of f.findings) {
      total[fi.severity] = (total[fi.severity] || 0) + 1;
      conf[fi.confidence] = (conf[fi.confidence] || 0) + 1;
      if (fi.confidence !== 'suspected') {
        actionableScore += (SEVERITY_WEIGHT[fi.severity] ?? 0) * 10 * (fi.confidence === 'confirmed' ? 1.0 : 0.6);
      }
    }
  }

  let level = '安全';
  if ((conf.confirmed || 0) + (conf.likely || 0) > 0) {
    if (total.critical > 0) level = '严重';
    else if (total.high > 0) level = '高危';
    else if (total.medium > 0) level = '中危';
    else if (total.low > 0) level = '低危';
  }

  return { files: perFile.length, findings, level, score: Math.round(actionableScore), bySeverity: total, byConfidence: conf };
}

/**
 * 从源码中提取 API 端点、路由（轻量版）
 */
export function extractEndpoints(source) {
  return collectCodeAssetMeta(source);
}
