// AegisScope MCP — 站点嗅探引擎（完整移植自 popup.js）
// 核心分析函数：analyzeSniffSignals → buildSniffSignalIndex → matchSniffSignal → scoreSniffFinding → resolveSniffFindings

import { AEGISSCOPE_SNIFF_RULES } from '../rules/sniff-rules.mjs';
import { readFileSync, existsSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));

// ─── 扩展规则按需加载 ──────────────────────────────

let _extendedRules = null;
let _extendedRulesLoaded = false;

function reviveRegex(json) {
  return JSON.parse(json, (key, val) => {
    if (val && val.__r === true) return new RegExp(val.s, val.f);
    return val;
  });
}

function loadExtendedSniffRules() {
  if (_extendedRulesLoaded) return _extendedRules;
  _extendedRulesLoaded = true;
  const extPath = resolve(__dirname, '../rules/sniff-rules-extended.json');
  if (!existsSync(extPath)) return null;
  try {
    _extendedRules = reviveRegex(readFileSync(extPath, 'utf-8'));
    return _extendedRules;
  } catch { return null; }
}

const SNIFF_REGEX_CACHE = new Map();
const SNIFF_MAX_EVIDENCE_PER_RULE = 24;
const SNIFF_STRONG_SOURCES = new Set(['headers', 'cookies', 'meta', 'globals', 'vueRuntime', 'jqueryRuntime']);
const SNIFF_MEDIUM_SOURCES = new Set(['scriptSrc', 'resourceUrl', 'url', 'htmlAttr', 'bodyAttr']);

// ─── Utils ────────────────────────────────────────────

const sniffUnique = (items) => Array.from(new Set((items || []).filter(Boolean)));
const sniffArray = (value) => Array.isArray(value) ? value : (value == null ? [] : [value]);

function sniffVersion(value) {
  const text = String(value || '').trim();
  if (!/^[A-Za-z0-9._-]{1,24}$/.test(text)) return '';
  if (/^\d{10,}$/.test(text)) return '';
  return text;
}

function sniffRegex(pattern) {
  const key = String(pattern || '');
  if (SNIFF_REGEX_CACHE.has(key)) return SNIFF_REGEX_CACHE.get(key);
  let regex;
  try { regex = new RegExp(key, 'i'); } catch { regex = /$a/; }
  if (SNIFF_REGEX_CACHE.size > 600) SNIFF_REGEX_CACHE.clear();
  SNIFF_REGEX_CACHE.set(key, regex);
  return regex;
}

function sniffCompact(value) {
  const text = String(value || '').replace(/\s+/g, ' ').trim();
  return text.length > 180 ? text.slice(0, 177) + '...' : text;
}

function sniffSlug(value) {
  return String(value || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'item';
}

// ─── Core Engine ─────────────────────────────────────

let _preparedRules = null;

function getPreparedSniffRules() {
  const core = AEGISSCOPE_SNIFF_RULES;
  const extended = loadExtendedSniffRules() || [];
  const rules = extended.length ? [...core, ...extended] : core;
  // 按长度缓存（避免每次 new array 导致 === 失效）
  const cacheKey = rules.length;
  if (_preparedRules?.key === cacheKey) return _preparedRules.data;
  const prepared = rules.map(rule => ({
    ...rule,
    preparedMatchers: (rule.matchers || []).map(m => ({
      ...m,
      hintLower: String(m.hint || m.contains || '').toLowerCase(),
      keyLower: String(m.key || '').toLowerCase()
    }))
  }));
  _preparedRules = { key: cacheKey, data: prepared };
  return prepared;
}

export function buildSniffSignalIndex(signals) {
  const haystack = (items, limit = 1000000) => sniffArray(items).join('\n').slice(0, limit).toLowerCase();
  return {
    headerKeys: new Set(Object.keys(signals.headers || {}).map(k => k.toLowerCase())),
    metaKeys: new Set(Object.keys(signals.meta || {}).map(k => k.toLowerCase())),
    cookieKeys: new Set(Object.keys(signals.cookies || {}).map(k => k.toLowerCase())),
    globals: new Set(Object.keys(signals.globals || {})),
    htmlAttrs: new Set(Object.keys(signals.htmlAttrs || {}).map(k => k.toLowerCase())),
    bodyAttrs: new Set(Object.keys(signals.bodyAttrs || {}).map(k => k.toLowerCase())),
    haystacks: {
      html: haystack(signals.html),
      text: haystack(signals.text, 180000),
      css: haystack(signals.css, 240000),
      title: haystack(signals.title, 8000),
      url: haystack(signals.url, 8000),
      scripts: haystack(signals.scripts, 360000),
      scriptSrc: haystack(signals.scriptSrc, 360000),
      resourceUrl: haystack(signals.resourceUrls, 360000),
      resourceHost: haystack(signals.resourceHosts, 120000),
      xhrHost: haystack(signals.xhrHosts, 120000),
      linkHref: haystack(signals.linkHrefs, 240000),
      styleHref: haystack(signals.styleHrefs, 180000),
      className: haystack(signals.classNames, 160000),
      id: haystack(signals.ids, 80000),
      vueMarker: haystack(signals.vueMarkers, 8000),
      vueRuntime: haystack(signals.vueRuntime, 12000),
      jqueryRuntime: haystack(signals.jqueryRuntime, 12000),
      selector: haystack(signals.selectorMatches, 120000)
    }
  };
}

function sniffSourceAvailable(signals, source) {
  if (!source) return Boolean(signals.html);
  if (source === 'headers') return Object.keys(signals.headers || {}).length > 0;
  if (source === 'cookies') return Object.keys(signals.cookies || {}).length > 0;
  if (source === 'meta') return Object.keys(signals.meta || {}).length > 0;
  if (source === 'globals') return Object.keys(signals.globals || {}).length > 0;
  if (source === 'scriptSrc') return Boolean(signals.scriptSrc?.length);
  if (source === 'scripts') return Boolean(signals.scripts?.length);
  if (source === 'css') return Boolean(signals.css);
  if (source === 'className') return Boolean(signals.classNames?.length);
  if (source === 'id') return Boolean(signals.ids?.length);
  if (source === 'vueMarker') return Boolean(signals.vueMarkers?.length);
  if (source === 'vueRuntime') return Boolean(signals.vueRuntime?.length);
  if (source === 'jqueryRuntime') return Boolean(signals.jqueryRuntime?.length);
  if (source === 'linkHref') return Boolean(signals.linkHrefs?.length);
  if (source === 'styleHref') return Boolean(signals.styleHrefs?.length);
  if (source === 'resourceUrl') return Boolean(signals.resourceUrls?.length);
  if (source === 'resourceHost') return Boolean(signals.resourceHosts?.length);
  if (source === 'xhrHost') return Boolean(signals.xhrHosts?.length);
  if (source === 'selector') return Boolean(signals.selectorMatches?.length);
  if (source === 'htmlAttr') return Boolean(Object.keys(signals.htmlAttrs || {}).length);
  if (source === 'bodyAttr') return Boolean(Object.keys(signals.bodyAttrs || {}).length);
  if (source === 'title') return Boolean(signals.title);
  if (source === 'url') return Boolean(signals.url);
  if (source === 'text') return Boolean(signals.text);
  return Boolean(signals.html);
}

function sniffMatcherCanRun(signals, signalIndex, matcher) {
  if (!sniffSourceAvailable(signals, matcher.source)) return false;
  if (matcher.source === 'headers' && matcher.keyLower && !signalIndex.headerKeys.has(matcher.keyLower)) return false;
  if (matcher.source === 'meta' && matcher.keyLower && !signalIndex.metaKeys.has(matcher.keyLower)) return false;
  if (matcher.source === 'globals' && matcher.key && !signalIndex.globals.has(matcher.key)) return false;
  if (matcher.source === 'htmlAttr' && matcher.keyLower && !signalIndex.htmlAttrs.has(matcher.keyLower)) return false;
  if (matcher.source === 'bodyAttr' && matcher.keyLower && !signalIndex.bodyAttrs.has(matcher.keyLower)) return false;
  if (matcher.source === 'selector' && matcher.selector && !signalIndex.haystacks.selector.includes(String(matcher.selector).toLowerCase())) return false;
  if (matcher.source === 'cookies' && matcher.keyLower) {
    const hasCookie = matcher.keyLower.endsWith('_')
      ? Array.from(signalIndex.cookieKeys).some(n => n.startsWith(matcher.keyLower))
      : signalIndex.cookieKeys.has(matcher.keyLower);
    if (!hasCookie) return false;
  }
  if (matcher.hintLower) {
    const text = signalIndex.haystacks[matcher.source];
    if (typeof text === 'string' && text && !text.includes(matcher.hintLower)) return false;
  }
  return true;
}

function valuesForSniffSource(signals, matcher) {
  if (matcher.source === 'headers') {
    if (!matcher.key) return Object.entries(signals.headers || {}).flatMap(([k, v]) => sniffArray(v).map(v2 => ({ source: 'Header', sourceType: 'headers', key: k, value: v2 })));
    return sniffArray(signals.headers?.[String(matcher.key).toLowerCase()]).map(v => ({ source: '响应头', sourceType: 'headers', key: matcher.key, value: v }));
  }
  if (matcher.source === 'cookies') {
    const key = String(matcher.key || '');
    if (key.endsWith('_')) return Object.entries(signals.cookies || {}).filter(([k]) => k.toLowerCase().startsWith(key.toLowerCase())).map(([k, v]) => ({ source: 'Cookie', sourceType: 'cookies', key: k, value: v }));
    const v = signals.cookies?.[key.toLowerCase()] ?? signals.cookies?.[key];
    return v !== undefined ? [{ source: 'Cookie', sourceType: 'cookies', key, value: v }] : [];
  }
  if (matcher.source === 'meta') return sniffArray(signals.meta?.[String(matcher.key).toLowerCase()]).map(v => ({ source: 'Meta', sourceType: 'meta', key: matcher.key, value: v }));
  if (matcher.source === 'globals') { const v = signals.globals?.[matcher.key]; return v === undefined ? [] : [{ source: '运行时', sourceType: 'globals', key: matcher.key, value: v }]; }
  if (matcher.source === 'scriptSrc') return (signals.scriptSrc || []).map(v => ({ source: '脚本', sourceType: 'scriptSrc', value: v }));
  if (matcher.source === 'scripts') return (signals.scripts || []).map((v, i) => ({ source: '内联脚本', sourceType: 'scripts', key: `script#${i + 1}`, value: v }));
  if (matcher.source === 'css') return [{ source: 'CSS', sourceType: 'css', value: signals.css || '' }];
  if (matcher.source === 'className') return (signals.classNames || []).map(v => ({ source: 'Class', sourceType: 'className', value: v }));
  if (matcher.source === 'id') return (signals.ids || []).map(v => ({ source: 'ID', sourceType: 'id', value: v }));
  if (matcher.source === 'vueMarker') return (signals.vueMarkers || []).map(v => ({ source: 'Vue Marker', sourceType: 'vueMarker', value: v }));
  if (matcher.source === 'vueRuntime') return (signals.vueRuntime || []).map(v => ({ source: 'Vue Runtime', sourceType: 'vueRuntime', value: v }));
  if (matcher.source === 'jqueryRuntime') return (signals.jqueryRuntime || []).map(v => ({ source: 'jQuery Runtime', sourceType: 'jqueryRuntime', value: v }));
  if (matcher.source === 'linkHref') return (signals.linkHrefs || []).map(v => ({ source: 'Link', sourceType: 'linkHref', value: v }));
  if (matcher.source === 'styleHref') return (signals.styleHrefs || []).map(v => ({ source: '样式表', sourceType: 'styleHref', value: v }));
  if (matcher.source === 'resourceUrl') return (signals.resourceUrls || []).map(v => ({ source: '资源', sourceType: 'resourceUrl', value: v }));
  if (matcher.source === 'resourceHost') return (signals.resourceHosts || []).map(v => ({ source: '资源域名', sourceType: 'resourceHost', value: v }));
  if (matcher.source === 'xhrHost') return (signals.xhrHosts || []).map(v => ({ source: '接口域名', sourceType: 'xhrHost', value: v }));
  if (matcher.source === 'selector') return (signals.selectorMatches || []).map(v => ({ source: 'DOM选择器', sourceType: 'selector', value: v }));
  if (matcher.source === 'htmlAttr') { const v = signals.htmlAttrs?.[String(matcher.key || '').toLowerCase()]; return v === undefined ? [] : [{ source: 'HTML属性', sourceType: 'htmlAttr', key: matcher.key, value: v || matcher.key }]; }
  if (matcher.source === 'bodyAttr') { const v = signals.bodyAttrs?.[String(matcher.key || '').toLowerCase()]; return v === undefined ? [] : [{ source: 'Body属性', sourceType: 'bodyAttr', key: matcher.key, value: v || matcher.key }]; }
  if (matcher.source === 'title') return [{ source: '标题', sourceType: 'title', value: signals.title || '' }];
  if (matcher.source === 'url') return [{ source: 'URL', sourceType: 'url', value: signals.url || '' }];
  if (matcher.source === 'text') return [{ source: '正文', sourceType: 'text', value: signals.text || '' }];
  return [{ source: 'HTML', sourceType: 'html', value: signals.html || '' }];
}

function formatSniffMatcherVersion(version, format) {
  const text = String(version || '').trim();
  if (format === 'jqueryCompact' && /^\d{2,4}$/.test(text)) {
    if (text.length === 2) return `${text[0]}.${text[1]}`;
    if (text.length === 3) return `${text[0]}.${text[1]}.${text[2]}`;
    return `${text[0]}.${text.slice(1, -1)}.${text.slice(-1)}`;
  }
  return text;
}

function matchSniffSignal(signals, matcher) {
  const values = valuesForSniffSource(signals, matcher);
  const out = [];
  for (const item of values) {
    const value = String(item.value ?? '');
    if (!value) continue;
    let matched = false, matchText = '', version = '';

    if (matcher.equals != null) {
      matched = value === String(matcher.equals);
      matchText = value;
    } else if (matcher.all) {
      matched = sniffArray(matcher.all).every(p => value.toLowerCase().includes(String(p).toLowerCase()));
      matchText = sniffArray(matcher.all).join(' + ');
    } else if (matcher.contains) {
      matched = value.toLowerCase().includes(String(matcher.contains).toLowerCase());
      matchText = matcher.contains;
    } else if (matcher.regex) {
      if (matcher.hint && !value.toLowerCase().includes(String(matcher.hint).toLowerCase())) continue;
      const match = sniffRegex(matcher.regex).exec(value);
      matched = !!match;
      matchText = match?.[0] || '';
      if (matched) {
        if (Array.isArray(matcher.version)) version = matcher.version.map(i => match?.[i]).find(Boolean) || '';
        else if (matcher.version && match?.[matcher.version]) version = match[matcher.version];
        if (!version && matcher.versionRegex) {
          const vm = sniffRegex(matcher.versionRegex).exec(value);
          version = Array.from(vm || []).slice(1).find(Boolean) || '';
        }
        version = formatSniffMatcherVersion(version, matcher.versionFormat);
      }
    }
    if (matched) {
      out.push({
        source: item.source, sourceType: item.sourceType || matcher.source || '',
        sourceKey: `${item.source || ''}:${item.key || matcher.key || matcher.source || ''}`,
        key: item.key || matcher.key || '', value: sniffCompact(matchText || value),
        context: sniffCompact(value), score: matcher.score || 60, version: sniffVersion(version)
      });
    }
  }
  return out;
}

function uniqueSniffEvidence(items) {
  const seen = new Set();
  return items.filter(item => {
    const key = `${item.source}|${item.key}|${item.value}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function scoreSniffFinding(rule, evidences) {
  const uniqueSources = new Set(evidences.map(e => e.sourceKey || e.source || ''));
  const sorted = [...evidences].map(e => Math.max(1, Math.min(100, e.score || 60))).sort((a, b) => b - a);
  if (!sorted.length) return 0;
  let score = sorted[0];
  for (const extra of sorted.slice(1, 6)) score += Math.max(2, Math.round(extra * 0.28));
  if (uniqueSources.size > 1) score += Math.min(12, (uniqueSources.size - 1) * 4);
  if (rule.strongSourceBonus && evidences.some(e => rule.strongSourceBonus.includes(e.sourceType))) score += 6;
  return Math.min(100, score);
}

function bestSniffVersion(current, candidate) {
  const left = sniffVersion(current), right = sniffVersion(candidate);
  if (!right) return left;
  if (!left) return right;
  const w = (v) => { const t = sniffVersion(v); if (!t) return 0; let w = Math.min(40, t.length); if (/\d+\.\d+/.test(t)) w += 20; if (/\d{8,}$/.test(t)) w -= 30; return w; };
  return w(right) > w(left) ? right : left;
}

function bestSniffEvidenceVersion(evidences) {
  const priority = ['globals', 'vueRuntime', 'jqueryRuntime', 'meta', 'headers', 'scriptSrc', 'resourceUrl', 'html', 'scripts', 'text'];
  let best = '';
  for (const sourceType of priority) {
    for (const e of evidences.filter(e => e.sourceType === sourceType)) {
      best = bestSniffVersion(best, e.version);
      if (best) return best;
    }
  }
  return '';
}

function sniffVersionMatch(text, pattern) {
  try {
    const match = sniffRegex(pattern).exec(String(text || ''));
    return sniffVersion(Array.from(match || []).slice(1).find(Boolean) || '');
  } catch { return ''; }
}

function sniffVersionAliases(rule) {
  const raw = sniffUnique([rule.id, rule.name, String(rule.name).replace(/\.js$/i, ''), String(rule.name).replace(/[^A-Za-z0-9]+/g, '')]);
  return sniffUnique(raw.flatMap(item => [item.toLowerCase().replace(/[^a-z0-9._-]+/g, ''), item.toLowerCase().replace(/[^a-z0-9]+/g, '')])).filter(i => i.length >= 2);
}

function sniffVersionPatternsForAlias(alias) {
  const s = alias.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return [
    `${s}@([0-9]+(?:\\.[0-9A-Za-z_-]+){1,4})`,
    `${s}(?:[._-]|%40)([0-9]+(?:\\.[0-9A-Za-z_-]+){1,4})(?:[._-]|/|%2F|$)`,
    `${s}(?:/|%2F)([0-9]+(?:\\.[0-9A-Za-z_-]+){1,4})(?:/|%2F|$)`,
    `${s}\\s*(?:/|:|v(?:ersion)?\\s*)\\s*([0-9]+(?:\\.[0-9A-Za-z_-]+){1,4})`
  ];
}

function inferSniffVersion(rule, evidences) {
  const aliases = sniffVersionAliases(rule);
  for (const ev of evidences || []) {
    const text = `${ev.value || ''} ${ev.context || ''}`;
    for (const p of rule.versionPatterns || []) { const v = sniffVersionMatch(text, p); if (v) return v; }
    for (const alias of aliases) {
      for (const p of sniffVersionPatternsForAlias(alias)) { const v = sniffVersionMatch(text, p); if (v) return v; }
    }
    const qv = sniffVersionMatch(text, '[?&](?:ver|v|version)=([0-9]+(?:\\.[0-9A-Za-z_-]+){1,4})');
    if (qv) return qv;
  }
  return '';
}

function isWeakSniffFinding(rule, evidences, score) {
  const sourceTypes = new Set(evidences.map(e => e.sourceType || ''));
  const hasStrong = evidences.some(e => SNIFF_STRONG_SOURCES.has(e.sourceType) && (e.score || 0) >= 70);
  const hasMedium = evidences.some(e => SNIFF_MEDIUM_SOURCES.has(e.sourceType) && (e.score || 0) >= 78);
  if (hasStrong || (hasMedium && score >= 82)) return false;
  if (evidences.length >= 2 && score >= 88) return false;
  const weakOnly = [...sourceTypes].every(s => ['html', 'text', 'css', 'scripts', 'className', 'id'].includes(s));
  return weakOnly && score < Math.max(rule.minScore || 60, 86);
}

function mergeSniffFinding(byName, item) {
  const existing = byName.get(item.name);
  if (!existing) { byName.set(item.name, { ...item, evidences: [...(item.evidences || [])] }); return; }
  existing.score = Math.max(existing.score, item.score);
  existing.version = bestSniffVersion(existing.version, item.version);
  existing.evidences = uniqueSniffEvidence([...(existing.evidences || []), ...(item.evidences || [])]).slice(0, 8);
  existing.infers = sniffUnique([...(existing.infers || []), ...(item.infers || [])]);
  existing.excludes = sniffUnique([...(existing.excludes || []), ...(item.excludes || [])]);
  existing.requires = sniffUnique([...(existing.requires || []), ...(item.requires || [])]);
}

function sniffImpliedCategory(name) {
  const n = String(name || '');
  if (/vue|react|angular|svelte|next|nuxt/i.test(n)) return 'JavaScript 框架';
  if (/jquery|lodash|moment|axios/i.test(n)) return 'JavaScript 库';
  if (/nginx|apache|iis|caddy|tomcat/i.test(n)) return 'Web 服务器';
  if (/php|python|java|node|go/i.test(n)) return '编程语言';
  if (/wordpress|drupal|joomla/i.test(n)) return 'CMS';
  return '其他';
}

function sniffCategoryRank(cat) {
  const order = ['内容管理系统（CMS）', 'Web 服务器', '编程语言', 'JavaScript 框架', 'JavaScript 库', 'CDN', '安全头', 'UI 框架', '前端框架', '统计', '分析工具', '电子商务', '论坛'];
  return order.indexOf(cat) === -1 ? 99 : order.indexOf(cat);
}

export function resolveSniffFindings(items) {
  const byName = new Map();
  for (const item of items) mergeSniffFinding(byName, item);
  // 处理 requires 约束
  for (const [name, item] of Array.from(byName.entries())) {
    if (sniffArray(item.requires).filter(Boolean).length && !sniffArray(item.requires).some(t => byName.has(t))) {
      byName.delete(name);
    }
  }
  // 处理 infers 推断
  for (const item of Array.from(byName.values())) {
    for (const implied of item.infers || []) {
      if (!byName.has(implied)) {
        mergeSniffFinding(byName, {
          id: sniffSlug(implied), name: implied, category: sniffImpliedCategory(implied),
          score: Math.min(80, item.score), version: '',
          evidences: [{ source: '关联推断', key: item.name, value: `${item.name} => ${implied}`, context: `${item.name} => ${implied}`, score: Math.min(80, item.score), sourceType: '推断' }],
          infers: [], excludes: [], requires: []
        });
      }
    }
  }
  // 处理 excludes 互斥
  for (const item of Array.from(byName.values())) {
    for (const excluded of item.excludes || []) {
      if (excluded && excluded !== item.name) byName.delete(excluded);
    }
  }
  return Array.from(byName.values()).sort((a, b) =>
    sniffCategoryRank(a.category) - sniffCategoryRank(b.category) || b.score - a.score || a.name.localeCompare(b.name)
  );
}

export function analyzeSniffSignals(signals) {
  const rules = getPreparedSniffRules();
  const signalIndex = buildSniffSignalIndex(signals);
  const detected = [];

  for (const rule of rules) {
    const evidences = [];
    let version = '';
    for (const matcher of rule.preparedMatchers || []) {
      if (!sniffMatcherCanRun(signals, signalIndex, matcher)) continue;
      for (const item of matchSniffSignal(signals, matcher)) {
        evidences.push(item);
        version = bestSniffVersion(version, item.version);
        if (evidences.length >= SNIFF_MAX_EVIDENCE_PER_RULE) break;
      }
      if (evidences.length >= SNIFF_MAX_EVIDENCE_PER_RULE) break;
    }
    if (!evidences.length) continue;
    const uniq = uniqueSniffEvidence(evidences);
    version = bestSniffVersion(version, bestSniffEvidenceVersion(uniq));
    version = bestSniffVersion(version, inferSniffVersion(rule, uniq));
    const score = scoreSniffFinding(rule, uniq);
    const minScore = rule.minScore || 60;
    const minEvidence = rule.minEvidence || 1;
    if (isWeakSniffFinding(rule, uniq, score)) continue;
    if (score < minScore || uniq.length < minEvidence) continue;
    detected.push({
      id: rule.id, name: rule.name, category: rule.category || '其他',
      version, score, evidences: uniq.slice(0, 10),
      infers: rule.infers || [], excludes: rule.excludes || [], requires: rule.requires || []
    });
  }
  return resolveSniffFindings(detected);
}

// 缓存：避免同一 URL 短时间内重复扫描
const sniffCache = new Map();
const SNIFF_CACHE_TTL = 10 * 60 * 1000; // 10 分钟

export function getSniffCache(url) {
  const entry = sniffCache.get(url);
  if (entry && Date.now() - entry.time < SNIFF_CACHE_TTL) return entry.result;
  return null;
}

export function setSniffCache(url, result) {
  sniffCache.set(url, { time: Date.now(), result });
  if (sniffCache.size > 200) sniffCache.delete(sniffCache.keys().next().value);
}
