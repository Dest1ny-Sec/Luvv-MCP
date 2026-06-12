#!/usr/bin/env node
// 从原 AegisScope 扩展中提取规则数据，转换为 ESM 模块
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const SRC = resolve(__dirname, '../../AegisScope-main');

// 沙箱环境，提供原版代码需要的全局变量
function createSandbox() {
  const sandbox = { window: {}, self: {}, atob, btoa, escape, unescape, decodeURIComponent, URL, RegExp, Object, Array, Set, Map, Date, Promise, Math };
  return sandbox;
}

// 从 JS 文件中提取 window.X / self.X 数组
function extractFromFile(filePath, varNames) {
  const sandbox = createSandbox();
  const code = readFileSync(filePath, 'utf-8');

  // 用 VM 风格的沙箱执行
  const fn = new Function('window', 'self', 'atob', 'btoa', 'escape', 'unescape', 'decodeURIComponent', 'URL', code);
  fn(sandbox.window, sandbox.self, atob, btoa, escape, unescape, decodeURIComponent, URL);

  const results = {};
  for (const name of varNames) {
    const val = sandbox.window[name] || sandbox.self[name];
    if (val !== undefined) results[name] = val;
  }
  return results;
}

const files = [
  {
    src: 'rules/sniff-rules.js',
    vars: ['AEGISSCOPE_SNIFF_RULES'],
    dest: 'src/rules/sniff-rules.mjs'
  },
  // rules.js 含 validate() 函数，无法自动提取，保持手动移植版本
  {
    src: 'rules/fingerprint-rules.js',
    vars: ['AEGISSCOPE_FINGERPRINT_RULES'],
    dest: 'src/rules/fingerprint-rules.mjs'
  },
  {
    src: 'scripts/modules/ua-profiles.js',
    vars: ['AEGISSCOPE_UA_FALLBACK_PROFILES'],
    dest: 'src/rules/ua-profiles.mjs'
  }
];

const outDir = resolve(__dirname, '..');
for (const file of files) {
  console.log(`提取: ${file.src} → ${file.dest}`);
  try {
    const data = extractFromFile(resolve(SRC, file.src), file.vars);
    const outPath = resolve(outDir, file.dest);

    // 确保目录存在
    mkdirSync(dirname(outPath), { recursive: true });

    let output = '// 自动提取自 AegisScope 原扩展\n';
    for (const [name, value] of Object.entries(data)) {
      // 处理 RegExp 对象 — 需要保留原始正则
      const jsonStr = JSON.stringify(value, (key, val) => {
        if (val instanceof RegExp) {
          return { __regex__: true, source: val.source, flags: val.flags };
        }
        return val;
      }, 2);

      // 还原 RegExp
      const restored = jsonStr.replace(
        /\{\s*"__regex__":\s*true,\s*"source":\s*"([^"]*)",\s*"flags":\s*"([^"]*)"\s*\}/g,
        '/$1/$2'
      );

      output += `export const ${name} = ${restored};\n`;
    }

    writeFileSync(outPath, output, 'utf-8');
    console.log(`  ✓ 已写入 ${outPath}`);
  } catch (err) {
    console.error(`  ✗ 失败: ${err.message}`);
  }
}

console.log('提取完成');
