// AegisScope MCP — Playwright 页面信号采集器
// v3: + selector 匹配采集 + 深度 Vue 检测 + 重试逻辑 + SourceMap 日志

let browser = null;
let idleTimer = null;
const IDLE_TIMEOUT = 120_000; // 2 分钟闲置自动关闭浏览器

const VALID_PROTOCOLS = new Set(['http:', 'https:']);

// 内网/保留 IP 和特殊主机名黑名单
const BLOCKED_HOSTS = [
  'localhost', '127.0.0.1', '0.0.0.0',
  '169.254.169.254',          // AWS / GCP / Azure metadata
  'metadata.google.internal',  // GCP
  'metadata',                  // 某些云平台
  '[::1]', '::1',
];
const BLOCKED_CIDR = [
  { prefix: [10], mask: 8 },           // 10.0.0.0/8
  { prefix: [172, 16], mask: 12 },     // 172.16.0.0/12
  { prefix: [192, 168], mask: 16 },    // 192.168.0.0/16
  { prefix: [100, 64], mask: 10 },     // 100.64.0.0/10 (CGNAT)
  { prefix: [198, 18], mask: 15 },     // 198.18.0.0/15 (benchmark)
  { prefix: [169, 254], mask: 16 },    // 169.254.0.0/16 (link-local)
];

function isBlockedHost(hostname) {
  const lower = hostname.toLowerCase();
  if (BLOCKED_HOSTS.some(h => lower === h || lower.endsWith('.' + h))) return true;
  // 检查 IPv4
  const ipParts = lower.split('.');
  if (ipParts.length === 4 && ipParts.every(p => /^\d{1,3}$/.test(p))) {
    const octets = ipParts.map(Number);
    for (const cidr of BLOCKED_CIDR) {
      let match = true;
      for (let i = 0; i < cidr.prefix.length; i++) {
        if (octets[i] !== cidr.prefix[i]) { match = false; break; }
      }
      if (match) return true;
    }
  }
  return false;
}

function validateUrl(url) {
  try {
    const parsed = new URL(url);
    if (!VALID_PROTOCOLS.has(parsed.protocol)) throw new Error(`不支持的协议: ${parsed.protocol}。仅支持 http/https。`);
    if (isBlockedHost(parsed.hostname)) throw new Error(`禁止访问内网地址: ${parsed.hostname}`);
    return parsed.href;
  } catch (err) {
    if (err.message.startsWith('不支持的协议') || err.message.startsWith('禁止访问')) throw err;
    throw new Error(`无效的 URL: ${url}`);
  }
}

function resetIdleTimer() {
  if (idleTimer) clearTimeout(idleTimer);
  idleTimer = setTimeout(async () => {
    if (browser?.isConnected()) {
      await browser.close().catch(() => {});
      browser = null;
    }
  }, IDLE_TIMEOUT);
  idleTimer.unref();
}

async function getBrowser() {
  resetIdleTimer();
  if (browser?.isConnected()) return browser;
  try {
    const { chromium } = await import('playwright');
    browser = await chromium.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage']
    });
    browser.on('disconnected', () => { browser = null; });
    return browser;
  } catch (err) {
    if (err.code === 'ERR_MODULE_NOT_FOUND' || err.message.includes('Cannot find module')) {
      throw new Error('Playwright 未安装。运行: npm install playwright && npx playwright install chromium');
    }
    throw new Error(`浏览器启动失败: ${err.message}`);
  }
}

// ─── 通用工具 ──────────────────────────────────────────

async function retry(fn, maxRetries = 2, label = '') {
  let lastErr;
  for (let i = 0; i <= maxRetries; i++) {
    try { return await fn(); } catch (err) {
      lastErr = err;
      if (i < maxRetries) await new Promise(r => setTimeout(r, 1000 * (i + 1)));
    }
  }
  throw lastErr;
}

// ─── Asset Collection ─────────────────────────────────

export async function collectAssets(url) {
  const safeUrl = validateUrl(url);
  const browser = await getBrowser();
  const page = await browser.newPage();

  try {
    await page.goto(safeUrl, { waitUntil: 'networkidle', timeout: 30000 });

    const assets = await page.evaluate(() => {
      const results = [];
      document.querySelectorAll('script[src]').forEach(el => {
        const src = el.src || el.getAttribute('src');
        if (src && !src.startsWith('data:') && !src.startsWith('blob:')) {
          results.push({ type: 'script', url: src, inline: false });
        }
      });
      document.querySelectorAll('script:not([src])').forEach((el, i) => {
        const c = el.textContent || '';
        if (c.trim().length) {
          results.push({ type: 'inline-script', url: `inline:${i}`, inline: true, size: c.length,
            content: c.length > 200000 ? c.slice(0, 200000) + '\n/* truncated */' : c });
        }
      });
      // SourceMap 引用
      document.querySelectorAll('script[src]').forEach(el => {
        const src = el.src || el.getAttribute('src');
        if (src && /\.map(?:[?#]|$)/i.test(src)) {
          results.push({ type: 'sourcemap', url: src, inline: false });
        }
      });
      // Performance API 资源
      try {
        performance.getEntriesByType('resource').forEach(e => {
          if (/\.(?:js|mjs|cjs|map)(?:[?#]|$)/i.test(e.name) && !results.some(r => r.url === e.name)) {
            results.push({ type: 'script', url: e.name, fromPerf: true });
          }
        });
      } catch {}
      return results;
    });

    const html = await page.content();
    return { url: safeUrl, html, assets };
  } finally {
    await page.close();
  }
}

// ─── Source Collection ─────────────────────────────────

export async function collectSources(url) {
  const safeUrl = validateUrl(url);
  const browser = await getBrowser();
  const page = await browser.newPage();
  const sources = [];
  const errors = [];

  try {
    await retry(() => page.goto(safeUrl, { waitUntil: 'networkidle', timeout: 30000 }), 1, 'page.goto');

    const sourceMapErrors = [];

    // HTML itself
    const html = await page.content();
    sources.push({ file: 'page.html', url: safeUrl, content: html, type: 'html' });

    // Inline scripts
    const inlineScripts = await page.evaluate(() =>
      Array.from(document.querySelectorAll('script:not([src])')).map((el, i) => ({
        index: i, content: el.textContent || ''
      })).filter(s => s.content.trim().length)
    );
    for (const s of inlineScripts) {
      sources.push({ file: `inline-${s.index}.js`, url: safeUrl, content: s.content, type: 'inline-script' });
    }

    // Script URLs
    const scriptUrls = await page.evaluate(() =>
      Array.from(document.querySelectorAll('script[src]')).map(el => el.src || el.getAttribute('src')).filter(Boolean)
    );

    // Determine page origin for same-origin detection
    const pageOrigin = new URL(safeUrl).origin;

    // Fetch scripts — same-origin via page context, cross-origin via Node.js fetch
    for (const scriptUrl of scriptUrls.slice(0, 30)) {
      let content = null;
      let fetchMethod = 'unknown';

      try {
        const scriptOrigin = new URL(scriptUrl).origin;
        if (scriptOrigin === pageOrigin || scriptUrl.startsWith('/')) {
          // Same-origin: use page context to leverage cookies
          content = await page.evaluate(async (u) => {
            try {
              const res = await fetch(u, { credentials: 'include' });
              if (!res.ok) return null;
              return await res.text();
            } catch { return null; }
          }, scriptUrl);
          fetchMethod = 'same-origin';
        }
      } catch {}

      // Cross-origin fallback: try Node.js fetch (no cookies, but may still work for public CDN)
      if (!content && scriptUrl.startsWith('http')) {
        try {
          const res = await fetch(scriptUrl, {
            headers: { 'User-Agent': 'AegisScope-MCP/1.0' },
            signal: AbortSignal.timeout(10000)
          });
          if (res.ok) {
            content = await res.text();
            fetchMethod = 'cross-origin';
          }
        } catch {}
      }

      if (content && content.length > 0) {
        sources.push({
          file: scriptUrl.split('/').pop() || 'script.js',
          url: scriptUrl,
          content: content.length > 500000 ? content.slice(0, 500000) + '\n/* truncated */' : content,
          type: 'script',
          fetchMethod
        });

        // Discover SourceMap references
        const sourceMapMatch = content.match(/\/\/[#@]\s*sourceMappingURL=(\S+\.map)\s*$/m);
        if (sourceMapMatch) {
          try {
            const mapUrl = new URL(sourceMapMatch[1], scriptUrl).href;
            let mapContent = null;
            try {
              const mapRes = await fetch(mapUrl, {
                headers: { 'User-Agent': 'AegisScope-MCP/1.0' },
                signal: AbortSignal.timeout(10000)
              });
              if (mapRes.ok) mapContent = await mapRes.text();
            } catch {}
            if (mapContent) {
              sources.push({
                file: (mapUrl.split('/').pop() || 'source.map'),
                url: mapUrl, type: 'sourcemap',
                content: mapContent.length > 1000000 ? mapContent.slice(0, 1000000) + '\n/* truncated */' : mapContent
              });
              // 尝试从 SourceMap 提取源码
              try {
                const mapJson = JSON.parse(mapContent);
                if (mapJson.sourcesContent) {
                  for (let i = 0; i < mapJson.sourcesContent.length; i++) {
                    if (mapJson.sourcesContent[i]) {
                      sources.push({
                        file: `sources/${mapJson.sources[i] || `source-${i}.js`}`,
                        url: mapUrl, type: 'sourcemap-source',
                        content: String(mapJson.sourcesContent[i]).length > 300000
                          ? String(mapJson.sourcesContent[i]).slice(0, 300000) + '\n/* truncated */'
                          : String(mapJson.sourcesContent[i])
                      });
                    }
                  }
                }
              } catch { sourceMapErrors.push(`SourceMap sources 解析失败: ${mapUrl}`); }
            } else { /* SourceMap 内容为空 */ }
          } catch { sourceMapErrors.push(`SourceMap 下载失败: ${sourceMapMatch[1]}`); }
        }
      } else {
        errors.push({ url: scriptUrl, reason: '无法获取内容（跨域限制或请求失败）' });
      }
    }

    return { sources, errors, sourceMapErrors };
  } finally {
    await page.close();
  }
}

// ─── Sniff Signal Collection ──────────────────────────

export async function collectSniffSignals(url) {
  const safeUrl = validateUrl(url);
  const browser = await getBrowser();
  const page = await browser.newPage();
  const resources = [];
  const headers = {};
  let mainHeaders = null;

  page.on('response', (response) => {
    const respHeaders = response.headers();
    const respUrl = response.url();
    const reqType = response.request().resourceType();
    resources.push({ url: respUrl, type: reqType, statusCode: response.status(), headers: respHeaders });
    if (reqType === 'document' && !mainHeaders) {
      mainHeaders = respHeaders;
      for (const [key, value] of Object.entries(respHeaders)) {
        const name = key.toLowerCase();
        if (!headers[name]) headers[name] = [];
        headers[name].push(String(value));
      }
    }
  });

  try {
    await retry(() => page.goto(safeUrl, { waitUntil: 'networkidle', timeout: 30000 }), 1, 'page.goto');

    // ── 基准信号（DOM 结构） ─────────────────────
    const baseSignals = await page.evaluate(() => {
      const s = {};
      s.url = location.href;
      s.title = document.title || '';
      s.html = document.documentElement.outerHTML.slice(0, 520000);
      s.text = (document.body?.innerText || '').slice(0, 220000);

      const meta = {};
      document.querySelectorAll('meta[name], meta[property], meta[http-equiv]').forEach(el => {
        const key = (el.getAttribute('name') || el.getAttribute('property') || el.getAttribute('http-equiv') || '').toLowerCase();
        const content = el.getAttribute('content') || '';
        if (key && content) { if (!meta[key]) meta[key] = []; meta[key].push(content); }
      });
      s.meta = meta;

      const cookies = {};
      document.cookie.split(';').forEach(c => {
        const [n, ...r] = c.split('='); const k = n.trim();
        if (k) cookies[k] = r.join('=').trim();
      });
      s.cookies = cookies;

      s.scriptSrc = Array.from(document.querySelectorAll('script[src]')).map(el => el.src || el.getAttribute('src')).filter(Boolean);

      let css = '';
      try { Array.from(document.styleSheets).forEach(sheet => { try { if (sheet.cssRules) Array.from(sheet.cssRules).forEach(r => { css += r.cssText + '\n'; }); } catch {} }); } catch {}
      s.css = css.slice(0, 240000);

      s.scripts = Array.from(document.querySelectorAll('script:not([src])')).map(el => el.textContent || '').filter(t => t.trim().length);
      s.classNames = [...new Set(Array.from(document.querySelectorAll('[class]')).flatMap(el => String(el.className || '').split(/\s+/)))].filter(Boolean).slice(0, 4000);
      s.ids = Array.from(document.querySelectorAll('[id]')).map(el => el.id).filter(Boolean).slice(0, 2000);
      s.linkHrefs = Array.from(document.querySelectorAll('link[href]')).map(el => el.href || el.getAttribute('href')).filter(Boolean);
      s.styleHrefs = Array.from(document.querySelectorAll('link[rel="stylesheet"][href]')).map(el => el.href || el.getAttribute('href')).filter(Boolean);

      s.vueMarkers = [];
      document.querySelectorAll('[data-v-], [data-v-owner]').forEach(el => {
        Array.from(el.attributes).forEach(attr => { if (attr.name.startsWith('data-v-')) s.vueMarkers.push(attr.name); });
      });

      s.htmlAttrs = {}; Array.from(document.documentElement.attributes).forEach(a => { s.htmlAttrs[a.name.toLowerCase()] = a.value; });
      s.bodyAttrs = {};
      if (document.body) Array.from(document.body.attributes).forEach(a => { s.bodyAttrs[a.name.toLowerCase()] = a.value; });

      // ── Selector 匹配采集 ─────────────────
      s.selectorMatches = [];

      // 从嗅探规则中提取的 selector matchers（常见 CSS 选择器）
      const selectors = [
        // CMS / 框架选择器
        'meta[content*="WordPress"]', 'meta[name="generator"]',
        'link[href*="wp-content"]', 'script[src*="wp-includes"]',
        'script[src*="jquery"]', 'script[src*="vue"]',
        'script[src*="react"]', 'script[src*="angular"]',
        'link[href*="bootstrap"]', 'link[href*="font-awesome"]',
        '[class*="elementor"]', '[class*="et_pb"]',
        'script[src*="shopify"]', '[class*="shopify"]',
        'script[src*="alipay"]', 'script[src*="wx-js-sdk"]',
        'script[src*="webpack"]', 'script[src*="vite"]',
        'link[href*="tailwindcss"]', '[class*="tailwind"]',
        // UI 框架
        '[class*="el-button"]', '[class*="ant-btn"]', '[class*="ant-"]',
        '[class*="v-btn"]', '[class*="q-btn"]', '[class*="layui"]',
        '[class*="arco-"]', '[class*="t-"]', '[class*="tdesign"]',
        // 统计 / 跟踪
        'script[src*="google-analytics"]', 'script[src*="gtag"]',
        'script[src*="googletagmanager"]', 'script[src*="baidu.com/hm.js"]',
        'script[src*="hm.baidu.com"]', 'script[src*="sensorsdata"]',
        'script[src*="matomo"]', 'script[src*="clarity.microsoft"]',
        // 组件库
        'script[src*="swiper"]', 'script[src*="echarts"]',
        'script[src*="highcharts"]', 'script[src*="chart.js"]',
        'script[src*="d3.js"]', 'script[src*="three.js"]',
        'script[src*="lodash"]', 'script[src*="moment"]',
        'script[src*="dayjs"]', 'script[src*="axios"]',
        'script[src*="sentry"]', 'script[src*="highlight.js"]',
        'script[src*="prism.js"]', 'script[src*="marked"]',
        // CDN
        'script[src*="cdnjs.cloudflare.com"]', 'script[src*="unpkg.com"]',
        'script[src*="jsdelivr.net"]', 'script[src*="cdn.bootcdn.net"]',
        'script[src*="staticfile.org"]',
        // 构建工具
        'script[src*="_next/static"]', 'script[src*="_nuxt/"]',
        'script[src*="__NEXT_DATA__"]', 'script[src*="__NUXT__"]',
        // 安全组件
        'script[src*="recaptcha"]', 'script[src*="hcaptcha"]',
        'script[src*="cloudflare"]', 'script[src*="challenges.cloudflare"]',
        // 其他
        'meta[property="og:"]', 'meta[name="twitter:"]',
        'link[rel="manifest"]', 'meta[name="theme-color"]',
        'script[src*="amp"]', 'link[rel="amphtml"]',
        'script[src*="firebase"]', 'script[src*="supabase"]',
        'script[src*="map.qq.com"]', 'script[src*="webapi.amap.com"]',
        'script[src*="api.map.baidu.com"]'
      ];

      for (const selector of selectors.slice(0, 2400)) {
        try {
          const el = document.querySelector(selector);
          if (el) {
            const val = el.tagName + (el.getAttribute('src') || el.getAttribute('href') || el.getAttribute('content') || el.textContent?.slice(0, 120) || '');
            s.selectorMatches.push(selector + '=' + val.slice(0, 180));
          }
        } catch {}
      }

      return s;
    });

    // ── 深度 Vue 运行时检测 ─────────────────────
    let runtime = { globals: {}, vueRuntime: [], jqueryRuntime: [] };
    try {
      runtime = await page.evaluate(() => {
        // 全局链检测
        const chains = [
          'Vue.version', 'Vue.config', '__VUE_DEVTOOLS_GLOBAL_HOOK__',
          'React.version', 'React', 'jQuery.fn.jquery', 'jQuery', '$',
          'angular.version.full', 'angular', 'moment.version', 'moment',
          'dayjs', 'axios', 'axios.defaults', 'lodash.VERSION', 'lodash', '_',
          'Bootstrap', 'bootstrap', 'Swiper', 'layui', 'echarts.version', 'echarts',
          'd3.version', 'd3', 'THREE.REVISION', 'THREE',
          'webpackJsonp', '__webpack_require__', '__vitePreload',
          '__NUXT__', '__NEXT_DATA__', 'Alpine.version', 'Alpine',
          'Shopify', 'Sentry', 'ga', 'gtag', '_hmt',
          'AMap', 'BMap', 'TMap', 'google', 'FB',
          'WebSocket', 'Stripe', 'PayPal', 'twttr',
          'Hammer', 'videojs', 'hljs', 'Prism', 'marked',
          'io', 'pdfjsLib', 'CodeMirror', 'Monaco', 'ace'
        ];
        const globals = {};
        for (const chain of chains) {
          try {
            const parts = chain.split('.');
            let val = window;
            for (const p of parts) { if (val == null) break; val = val[p]; }
            if (val !== undefined && val !== null)
              globals[chain] = typeof val === 'function' ? '[Function]' : typeof val === 'object' ? '[Object]' : String(val);
          } catch {}
        }

        // 深度 Vue 运行时检测
        const vueRuntime = [];
        const seenNodes = new WeakSet();
        try {
          const hook = window.__VUE_DEVTOOLS_GLOBAL_HOOK__;
          if (hook) {
            vueRuntime.push('Vue DevTools hook found');
            if (hook.apps) {
              for (const app of hook.apps || []) {
                try {
                  const version = app?.version || '';
                  if (version) vueRuntime.push(`Vue ${version} app`);
                  const router = app?.config?.globalProperties?.$router;
                  if (router) vueRuntime.push('Vue Router available');
                  const store = app?.config?.globalProperties?.$store;
                  if (store) vueRuntime.push('Vuex/Pinia store available');
                } catch {}
              }
            }
          }

          // DOM 深度遍历找 Vue 实例
          const queue = [document.documentElement];
          let scanned = 0;
          while (queue.length && scanned < 5000) {
            const node = queue.shift();
            scanned++;
            if (!node || seenNodes.has(node)) continue;
            seenNodes.add(node);

            if (node.__vue_app__) {
              const app = node.__vue_app__;
              const v = app?.version || app?.config?.version || '';
              vueRuntime.push(`Vue 3 instance ${v}`);
              try {
                const provides = app._context?.provides || app._instance?.provides || {};
                for (const key of Reflect.ownKeys(provides)) vueRuntime.push(`Vue provide: ${String(key)}`);
              } catch {}
            }
            if (node.__vue__) {
              vueRuntime.push('Vue 2 instance found');
              try { if (node.__vue__.$router) vueRuntime.push('Vue 2 Router available'); } catch {}
            }
            if (node._vnode || node.__vnode) {
              vueRuntime.push(`Vue vnode: ${String(node.tagName || node.nodeName || 'element')}`);
            }
            try { if (node.children) for (const c of node.children) queue.push(c); } catch {}
          }
        } catch (e) { vueRuntime.push('Vue inspect error: ' + e.message); }

        // 深度 jQuery 检测
        const jqueryRuntime = [];
        try {
          const jq = window.jQuery || window.$;
          if (jq?.fn?.jquery) {
            jqueryRuntime.push(`jQuery ${jq.fn.jquery}`);
            if (jq.migrateVersion) jqueryRuntime.push(`jQuery Migrate ${jq.migrateVersion}`);
            if (jq.ui?.version) jqueryRuntime.push(`jQuery UI ${jq.ui.version}`);
            if (jq.mobile?.version) jqueryRuntime.push(`jQuery Mobile ${jq.mobile.version}`);
            // 检测常见插件
            for (const plugin of ['validate', 'cookie', 'dataTable', 'DataTable', 'slick', 'chosen', 'select2', 'fancybox', 'colorbox', 'lightbox', 'slimscroll', 'nicescroll']) {
              try { if (jq.fn[plugin]) jqueryRuntime.push(`jQuery plugin: ${plugin}`); } catch {}
            }
          }
        } catch {}

        return { globals, vueRuntime, jqueryRuntime };
      });
    } catch {}

    // ── 合并信号 ────────────────────────────────
    const allHeaders = { ...headers };
    if (mainHeaders) {
      for (const [k, v] of Object.entries(mainHeaders)) {
        if (!allHeaders[k.toLowerCase()]) allHeaders[k.toLowerCase()] = [];
        allHeaders[k.toLowerCase()].push(String(v));
      }
    }

    baseSignals.resourceUrls = resources.map(r => r.url).filter(Boolean);
    baseSignals.resourceHosts = [...new Set(resources.map(r => { try { return new URL(r.url).hostname; } catch { return ''; } }).filter(Boolean))];
    baseSignals.xhrHosts = [...new Set(resources.filter(r => r.type === 'xhr' || r.type === 'fetch').map(r => { try { return new URL(r.url).hostname; } catch { return ''; } }).filter(Boolean))];

    return {
      ...baseSignals,
      ...runtime,
      headers: allHeaders,
      resources
    };
  } finally {
    await page.close();
  }
}

// ─── HTTP Response Collection ──────────────────────────

export async function fetchHttpResponse(url) {
  const safeUrl = validateUrl(url);
  const browser = await getBrowser();
  const page = await browser.newPage();
  let responseInfo = null;

  page.on('response', (response) => {
    if (response.request().resourceType() === 'document' && !responseInfo) {
      responseInfo = {
        url: response.url(),
        status: response.status(),
        headers: response.headers()
      };
    }
  });

  try {
    await retry(() => page.goto(safeUrl, { waitUntil: 'domcontentloaded', timeout: 20000 }), 1, 'fetchHttpResponse');
    const body = await page.content();
    const title = await page.title();

    // 如果没有 document 响应（如直接导航失败），使用 fetch 兜底
    if (!responseInfo) {
      try {
        const res = await fetch(safeUrl, {
          headers: { 'User-Agent': 'AegisScope-MCP/1.0' },
          signal: AbortSignal.timeout(15000),
          redirect: 'follow'
        });
        const text = await res.text();
        const titleMatch = text.match(/<title[^>]*>([^<]+)<\/title>/i);
        return {
          url: res.url, status: res.status,
          headers: Object.fromEntries(res.headers.entries()),
          title: titleMatch?.[1] || '', body: text.slice(0, 100000), length: text.length
        };
      } catch {}
    }

    return {
      url: responseInfo?.url || safeUrl,
      requestedUrl: safeUrl,
      status: responseInfo?.status || 0,
      headers: responseInfo?.headers || {},
      title,
      body: body.slice(0, 100000),
      length: body.length
    };
  } finally {
    await page.close();
  }
}

// ─── Favicon Hash ──────────────────────────────────────

export async function getFaviconHash(url) {
  const safeUrl = validateUrl(url);
  try {
    const pageUrl = new URL(safeUrl);
    const faviconUrl = `${pageUrl.origin}/favicon.ico`;
    const res = await fetch(faviconUrl, {
      headers: { 'User-Agent': 'AegisScope-MCP/1.0' },
      signal: AbortSignal.timeout(8000)
    });
    if (!res.ok) return '';
    const buffer = await res.arrayBuffer();
    const bytes = new Uint8Array(buffer);

    // Convert to base64 then hash
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.slice(i, i + 0x8000));
    }
    const base64 = btoa(binary);
    const { mmh3Hash32 } = await import('../engines/fingerprint.js');
    return mmh3Hash32(base64);
  } catch {
    return '';
  }
}

// ─── Lifecycle ─────────────────────────────────────────

export async function closeBrowser() {
  if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
  if (browser) {
    await browser.close().catch(() => {});
    browser = null;
  }
}
