// AegisScope MCP — 指纹扫描引擎（移植自 fingerprint-scan.js）
// 基于 EHole 规则体系，支持 hash / all / contains / regex 四种匹配模式

import { AEGISSCOPE_FINGERPRINT_RULES } from '../rules/fingerprint-rules.mjs';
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

function loadExtendedFingerprintRules() {
  if (_extendedRulesLoaded) return _extendedRules;
  _extendedRulesLoaded = true;
  const extPath = resolve(__dirname, '../rules/fingerprint-rules-extended.json');
  if (!existsSync(extPath)) return null;
  try {
    _extendedRules = reviveRegex(readFileSync(extPath, 'utf-8'));
    return _extendedRules;
  } catch { return null; }
}

// ─── Utils ────────────────────────────────────────────

function mmh3Hash32(input) {
  let h1 = 0;
  const c1 = 0xcc9e2d51, c2 = 0x1b873593;
  const bytes = new TextEncoder().encode(input);
  const roundedEnd = bytes.length & ~3;
  for (let i = 0; i < roundedEnd; i += 4) {
    let k1 = (bytes[i] & 0xff) | ((bytes[i + 1] & 0xff) << 8) | ((bytes[i + 2] & 0xff) << 16) | ((bytes[i + 3] & 0xff) << 24);
    k1 = Math.imul(k1, c1); k1 = (k1 << 15) | (k1 >>> 17); k1 = Math.imul(k1, c2);
    h1 ^= k1; h1 = (h1 << 13) | (h1 >>> 19); h1 = (Math.imul(h1, 5) + 0xe6546b64) | 0;
  }
  let k1 = 0;
  switch (bytes.length & 3) {
    case 3: k1 ^= bytes[roundedEnd + 2] << 16;
    case 2: k1 ^= bytes[roundedEnd + 1] << 8;
    case 1: k1 ^= bytes[roundedEnd]; k1 = Math.imul(k1, c1); k1 = (k1 << 15) | (k1 >>> 17); k1 = Math.imul(k1, c2); h1 ^= k1;
  }
  h1 ^= bytes.length; h1 ^= h1 >>> 16; h1 = Math.imul(h1, 0x85ebca6b); h1 ^= h1 >>> 13; h1 = Math.imul(h1, 0xc2b2ae35); h1 ^= h1 >>> 16;
  return String(h1 | 0);
}

function compact(value) { const t = String(value || '').replace(/\s+/g, ' ').trim(); return t.length > 180 ? t.slice(0, 177) + '...' : t; }
function safeRegex(pattern) { try { return new RegExp(pattern, 'i'); } catch { return /$a/; } }
function cleanVersion(value) { const t = String(value || '').trim(); return /^[A-Za-z0-9._-]{1,32}$/.test(t) ? t : ''; }

function uniqueEvidence(items) {
  const seen = new Set();
  return (items || []).filter(item => { const k = `${item.source}|${item.key}|${item.url}|${item.value}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

function canonicalKey(item) {
  return String(item.name || item.id || '').toLowerCase().replace(/\s+/g, '').replace(/[()（）_\-·.]/g, '');
}

function isGenericName(name) {
  const n = String(name || '').toLowerCase().replace(/\s+/g, '').replace(/[()（）_\-·.]/g, '');
  return ['登录页面', '登陆页面', '登录系统', '后台登录', '后台管理', '管理后台', 'login', 'loginpage', 'adminlogin', 'webpage', 'defaultpage', 'portal'].includes(n);
}

function isGenericLoginTitle(value) {
  const n = String(value || '').toLowerCase().replace(/\s+/g, '').replace(/[|｜:：_\-·.]/g, '');
  return ['登录', '登陆', '登录系统', '用户登录', '系统登录', '后台登录', '管理登录', '登录页面', 'login', 'signin', 'adminlogin'].includes(n);
}

function isGenericErrorTitle(value) {
  return /(?:404|403|500|502|503|504|not found|forbidden|bad gateway|service unavailable|error|页面不存在|网页不存在|访问受限|访问限制|系统错误|错误信息|未备案|域名到期|网站关闭)/i.test(String(value || ''));
}

function isErrorLikeResponse(response) {
  if ([400, 401, 403, 404, 405, 408, 429, 500, 501, 502, 503, 504, 505].includes(Number(response.status || 0))) return true;
  return isGenericErrorTitle(response.title);
}

// ─── Core Matching ────────────────────────────────────

function valueItem(source, key, value) {
  const lower = String(value || '').toLowerCase();
  return { source, key: key || '', value, lower };
}

function valuesForMatcher(response, matcher) {
  if (matcher.source === 'body' && !isErrorLikeResponse(response)) return [valueItem('Body', '', response.body || '')];
  if (matcher.source === 'title' && !isErrorLikeResponse(response)) return [valueItem('Title', '', response.title || '')];
  if (matcher.source === 'url') return [valueItem('URL', '', `${response.url}\n${response.requestedUrl || ''}`)];
  if (matcher.source === 'script') return [valueItem('Script/URL', '', `${response.url}\n${response.body || ''}`)];
  if (matcher.source === 'favicon') return [valueItem('FaviconHash', '', response.faviconHash || '')];
  if (matcher.source === 'header') {
    const key = String(matcher.key || '').toLowerCase();
    if (!key) return Object.entries(response.headers || {}).flatMap(([k, vals]) =>
      Array.isArray(vals) ? vals.map(v => valueItem('Header', k, v)) : [valueItem('Header', k, String(vals))]
    );
    const vals = response.headers?.[key];
    if (!vals) return [];
    if (Array.isArray(vals)) return vals.map((v, i) => valueItem('Header', `${key}:${i}`, v));
    return [valueItem('Header', key, String(vals))];
  }
  return [valueItem('Body', '', response.body || '')];
}

function matchRule(response, matcher) {
  if (isErrorLikeResponse(response) && ['body', 'title', 'script'].includes(matcher.source) && !matcher.allowError) return null;
  const values = valuesForMatcher(response, matcher);
  for (const item of values) {
    const lower = item.lower || String(item.value || '').toLowerCase();
    const value = String(item.value || '');
    if (!value) continue;
    let matched = false, version = '', excerpt = '';

    if (matcher.hash) {
      const hashes = Array.isArray(matcher.hash) ? matcher.hash.map(String) : [String(matcher.hash)];
      matched = hashes.includes(value);
      excerpt = value;
    } else if (matcher.all) {
      const parts = (matcher.all || []).map(p => String(p).toLowerCase());
      matched = parts.every(p => lower.includes(p));
      excerpt = (matcher.all || []).join(' + ');
    } else if (matcher.contains) {
      matched = lower.includes(String(matcher.contains).toLowerCase());
      excerpt = matcher.contains;
    } else if (matcher.regex) {
      const match = (matcher._regex = matcher._regex || safeRegex(matcher.regex)).exec(value);
      matched = !!match;
      excerpt = match?.[0] || '';
      if (matcher.version && match?.[matcher.version]) version = match[matcher.version];
    }
    if (!matched) continue;
    if (item.source === 'Title' && isGenericLoginTitle(value) && !matcher.allowGenericTitle) continue;
    return {
      source: item.source, key: item.key || '', url: response.url,
      value: compact(excerpt || value), context: compact(value),
      score: matcher.score || 60, responseStatus: response.status || 0,
      version: cleanVersion(version)
    };
  }
  return null;
}

// ─── Scoring & Resolution ────────────────────────────

function scoreFinding(evidences) {
  const sorted = evidences.map(e => Math.max(1, Math.min(100, e.score || 60))).sort((a, b) => b - a);
  if (!sorted.length) return 0;
  let score = sorted[0];
  for (const extra of sorted.slice(1, 5)) score += Math.round(extra * 0.22);
  const sources = new Set(evidences.map(e => `${e.source}:${e.key}`));
  if (sources.size > 1) score += Math.min(12, (sources.size - 1) * 4);
  return Math.min(100, score);
}

function shouldAcceptFinding(rule, evidences, score) {
  if (!evidences.length) return false;
  if (evidences.some(e => e.source === 'FaviconHash')) return true;
  const best = evidences.reduce((top, e) => (e.score || 0) > (top.score || 0) ? e : top, evidences[0]);
  const bestScore = Math.max(1, Math.min(100, best.score || score || 0));

  // 多证据强信号
  if (evidences.length >= 2 && score >= Math.max(80, rule.minScore || 60)) {
    const weakOnly = evidences.every(e => e.source === 'Header' && e.key === 'set-cookie' && (e.score || 0) < 80);
    if (!weakOnly) return true;
  }

  // 单证据判断
  if (best.source === 'Header') return bestScore >= 90;
  if (best.source === 'Title') return bestScore >= 90 && !isGenericErrorTitle(best.value) && !isGenericLoginTitle(best.context || best.value);
  if (best.source === 'Body') return bestScore >= 94;
  if (best.source === 'Script/URL') return bestScore >= 86;
  if (best.source === 'URL') return bestScore >= 92;
  return score >= 90;
}

function inferVersion(rule, evidences) {
  const names = [rule.id, rule.name, String(rule.name || '').replace(/[^A-Za-z0-9]+/g, '')].filter(Boolean);
  for (const ev of evidences || []) {
    const text = `${ev.value} ${ev.context} ${ev.url}`;
    for (const name of names) {
      const s = String(name).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const v = cleanVersion(new RegExp(`${s}(?:@|/|-|_|\\s+v?)([0-9]+(?:\\.[0-9A-Za-z_-]+){1,4})`, 'i').exec(text)?.[1]);
      if (v) return v;
    }
  }
  return '';
}

function resolveFindings(items) {
  const byName = new Map();
  for (const item of items) {
    if (isGenericName(item.name)) continue;
    const key = canonicalKey(item);
    const existing = byName.get(key);
    if (!existing) { byName.set(key, { ...item }); continue; }
    existing.score = Math.max(existing.score, item.score);
    existing.version = existing.version || item.version || '';
    existing.evidences = uniqueEvidence([...(existing.evidences || []), ...(item.evidences || [])]).slice(0, 12);
  }
  return Array.from(byName.values()).sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
}

// ─── Preprocessing & Rules ────────────────────────────

let _preparedRules = null;

function getPreparedFingerprintRules() {
  const core = AEGISSCOPE_FINGERPRINT_RULES;
  const extended = loadExtendedFingerprintRules() || [];
  const rules = extended.length ? [...core, ...extended] : core;
  const cacheKey = rules.length;
  if (_preparedRules?.key === cacheKey) return _preparedRules.data;
  const prepared = rules.map(rule => ({
    ...rule,
    _matchers: (rule.matchers || []).map(m => ({
      ...m,
      _containsLower: m.contains ? String(m.contains).toLowerCase() : undefined,
      _allLower: m.all ? m.all.map(s => String(s).toLowerCase()) : undefined,
      _hashSet: m.hash ? new Set((Array.isArray(m.hash) ? m.hash : [m.hash]).map(String)) : undefined
    }))
  }));
  _preparedRules = { key: cacheKey, data: prepared };
  return prepared;
}

// ─── Main API ─────────────────────────────────────────

/**
 * 对单个 HTTP 响应执行指纹扫描
 * @param {object} response - { url, status, headers, title, body, faviconHash? }
 * @returns {Array} 指纹 findings
 */
export function fingerprintResponse(response) {
  const rules = getPreparedFingerprintRules();
  const evidenceByRule = new Map();

  for (const rule of rules) {
    if (isGenericName(rule.name)) continue;
    const bucket = evidenceByRule.get(rule.id) || { rule, evidences: [], version: '' };
    for (const matcher of rule._matchers || []) {
      const evidence = matchRule(response, matcher);
      if (!evidence) continue;
      bucket.evidences.push(evidence);
      if (!bucket.version && evidence.version) bucket.version = evidence.version;
    }
    if (bucket.evidences.length) evidenceByRule.set(rule.id, bucket);
  }

  const findings = [];
  for (const bucket of evidenceByRule.values()) {
    const uniq = uniqueEvidence(bucket.evidences);
    const score = scoreFinding(uniq);
    if (score < (bucket.rule.minScore || 60)) continue;
    if (!shouldAcceptFinding(bucket.rule, uniq, score)) continue;
    findings.push({
      id: bucket.rule.id, name: bucket.rule.name, category: bucket.rule.category || 'other',
      score, version: bucket.version || inferVersion(bucket.rule, uniq),
      evidences: uniq.slice(0, 12)
    });
  }
  return resolveFindings(findings);
}

/**
 * 计算 body/icon 内容的 MurmurHash3 指纹 hash
 */
export { mmh3Hash32 };

/**
 * 清除预编译缓存
 */
export function clearFingerprintCache() {
  _preparedRules = null;
}
