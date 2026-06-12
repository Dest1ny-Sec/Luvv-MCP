// AegisScope MCP — 工具函数
// 从原扩展 rules/rules.js 提取，去除浏览器依赖

/**
 * Base64URL 解码
 */
export function b64urlToStr(s) {
  s = String(s).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  try {
    const bin = atob(s);
    try { return decodeURIComponent(escape(bin)); } catch { return bin; }
  } catch { return null; }
}

/**
 * Luhn 算法校验（银行卡号等）
 */
export function luhnOk(num) {
  const d = String(num).replace(/\D/g, '');
  if (d.length < 13 || d.length > 19) return false;
  let sum = 0, alt = false;
  for (let i = d.length - 1; i >= 0; i--) {
    let n = d.charCodeAt(i) - 48;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n; alt = !alt;
  }
  return sum % 10 === 0;
}

/**
 * 香农熵计算（评估字符串随机性）
 */
export function shannonEntropy(str) {
  if (!str) return 0;
  const f = {};
  for (const c of str) f[c] = (f[c] || 0) + 1;
  let h = 0;
  const L = str.length;
  for (const k in f) { const p = f[k] / L; h -= p * Math.log2(p); }
  return h;
}

const PLACEHOLDER_LITERALS = new Set([
  'your-api-key', 'your_api_key', 'xxxxxxxx', 'changeme', 'placeholder',
  'example', 'test', 'demo', 'todo', 'replace-me', 'null', 'undefined',
  'password', 'string', '<your-key-here>', 'secret', 'apikey', 'token',
  '00000000000000000000', '11111111111111111111'
]);

/**
 * 检测是否为占位符/示例值
 */
export function isPlaceholder(v) {
  const s = String(v || '').trim().toLowerCase();
  if (PLACEHOLDER_LITERALS.has(s)) return true;
  if (/^(.)\1+$/.test(s)) return true;
  if (/^x+$/i.test(s)) return true;
  if (/^<[^>]+>$/.test(s)) return true;
  if (/^(?:abcdef|123456|qwerty)/i.test(s) && s.length < 16) return true;
  return false;
}

/**
 * 检测是否为文档示例域名
 */
export function isDocumentationDomain(host) {
  const h = String(host || '').toLowerCase();
  return /^(?:example|test|invalid|localhost)(?:\.|$)/.test(h) ||
    /\.(?:example|test|invalid)$/.test(h) ||
    /^(?:example\.com|example\.org|example\.net|test\.com)$/.test(h);
}

/**
 * 检测是否为保留/内网 IP
 */
export function isReservedIp(ip) {
  const parts = String(ip || '').split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c, d] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 18) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a === 255 && b === 255 && c === 255 && d === 255) return true;
  return false;
}

/**
 * 检测是否为国际电话号码格式
 */
export function isLikelyInternationalPhone(v) {
  const raw = String(v || '').trim();
  if (!/^\+/.test(raw)) return false;
  const d = raw.replace(/\D/g, '');
  if (d.length < 8 || d.length > 15) return false;
  if (/^(.)\1+$/.test(d)) return false;
  if (/^(?:0123456789|1234567890|9876543210|0987654321)/.test(d)) return false;
  return true;
}

/**
 * 检测源码片段是否在加密上下文中
 */
export function inCryptoContext(source, offset, len) {
  const w = 300;
  const lo = Math.max(0, offset - w);
  const hi = Math.min(source.length, offset + len + w);
  const ctx = source.slice(lo, hi);
  return /(?:CryptoJS\.(?:AES|DES|TripleDES|RC4)\s*\.\s*(?:encrypt|decrypt)|crypto\.(?:createCipher(?:iv)?|createDecipher(?:iv)?)|crypto\.subtle\.(?:encrypt|decrypt|importKey)|JSEncrypt|forge\.cipher|sm[234]\.(?:encrypt|decrypt|do(?:En|De)crypt))/i.test(ctx);
}

/**
 * 检测源码片段是否在安全敏感上下文中
 */
export function inSecuritySensitiveContext(source, offset, len) {
  const w = 200;
  const lo = Math.max(0, offset - w);
  const hi = Math.min(source.length, offset + len + w);
  const ctx = source.slice(lo, hi);
  return /(?:password|passwd|pwd|secret|token|sign(?:ature)?|hmac|salt|nonce|api[_-]?key|access[_-]?key|csrf|auth)/i.test(ctx);
}
