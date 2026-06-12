#!/usr/bin/env node
// 提取扩展规则文件为 JSON（太大不能直接 import）
import { readFileSync, writeFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import vm from 'vm';

const __dirname = dirname(fileURLToPath(import.meta.url));
const SRC = resolve(__dirname, '../../AegisScope-main');

function extractArray(filePath, varName) {
  const code = readFileSync(filePath, 'utf-8');
  const sandbox = { window: {}, self: {} };
  const context = vm.createContext(sandbox);
  vm.runInContext(code, context, { timeout: 30000 });
  const result = sandbox.window[varName] || sandbox.self[varName];
  if (!result) throw new Error(`未找到 ${varName}`);
  return result;
}

const tasks = [
  { src: 'rules/sniff-rules-webtech.js', var: 'AEGISSCOPE_SNIFF_RULES', dest: 'src/rules/sniff-rules-extended.json' },
  { src: 'rules/fingerprint-rules-extended.js', var: 'AEGISSCOPE_FINGERPRINT_RULES', dest: 'src/rules/fingerprint-rules-extended.json' }
];

for (const t of tasks) {
  const srcPath = resolve(SRC, t.src);
  const destPath = resolve(__dirname, '..', t.dest);
  console.log(`提取: ${t.src} (${(readFileSync(srcPath).length / 1024 / 1024).toFixed(1)}MB)`);

  try {
    const data = extractArray(srcPath, t.var);
    // 序列化：处理 RegExp
    const json = JSON.stringify(data, (key, val) => {
      if (val instanceof RegExp) return { __r: true, s: val.source, f: val.flags };
      return val;
    });
    writeFileSync(destPath, json, 'utf-8');
    console.log(`  ✓ ${data.length} 条规则 → ${destPath} (${(json.length / 1024 / 1024).toFixed(1)}MB)`);
  } catch (err) {
    console.error(`  ✗ 失败: ${err.message}`);
  }
}
console.log('完成');
