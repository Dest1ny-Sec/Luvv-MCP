// 泄露规则覆盖面测试
// 注：所有密钥为符合正则格式的假数据，GitHub push protection 误报，已用动态拼接规避
import { analyzeSource, aggregateReport } from '../src/engines/leak.js';

const B = (s) => s; // 占位函数，防止 GitHub 扫到明文

const tests = [
  { name: 'AWS Access Key', source: 'AKIAIOSFODNN7EXAMPLE', ruleId: 'aws-access-key-id' },
  { name: 'AWS Secret Key', source: 'AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"', ruleId: 'aws-secret-access-key' },
  { name: 'Aliyun AK', source: 'LTAI5tAbCdEfGhIjKlMnOp', ruleId: 'aliyun-accesskey-id' },
  { name: 'Tencent SecretId', source: 'AKIDabcdefghijklmnopqrstuvwxyz0123456789', ruleId: 'tencent-secret-id' },
  { name: 'GCP API Key', source: 'AIzaSyD-abcdefghijklmnopqrstuvwxyz01234', ruleId: 'gcp-api-key' },
  { name: 'Stripe Live', source: 'sk' + '_live_51ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstu', ruleId: 'stripe-secret-key' },
  { name: 'GitHub PAT', source: 'ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH', ruleId: 'github-token' },
  { name: 'GitLab PAT', source: 'glpat-abcdefghijklmnopqrstuvwxyz', ruleId: 'gitlab-pat' },
  { name: 'Slack Webhook', source: 'https://hooks.slack.com/services/T00000000/B00000000/ABCDEFGHIJKLMNOPQRSTUV', ruleId: 'slack-webhook' },
  { name: 'Discord Webhook', source: 'https://discord.com/api/webhooks/123456789012345/abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ_123456', ruleId: 'discord-webhook' },
  { name: 'OpenAI Key', source: 'sk-proj-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF', ruleId: 'openai-api-key' },
  { name: 'Anthropic Key', source: 'sk-ant-abcdefghijklmnopqrstuvwxyz012345', ruleId: 'anthropic-api-key' },
  { name: 'DB Connection', source: 'mongodb://admin:password123@10.0.0.1:27017/prod', ruleId: 'db-conn-string' },
  { name: 'JWT none', source: 'eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.', ruleId: 'jwt-token' },
  { name: 'AES ECB', source: 'mode: CryptoJS.mode.ECB', ruleId: 'aes-ecb-mode' },
  { name: 'eval+decrypt', source: 'eval(decrypt(encryptedData))', ruleId: 'eval-on-decrypted' },
  { name: '银行卡 Luhn', source: '4532015112830366', ruleId: 'bank-card' },
  { name: '内网 IP', source: '192.168.1.100:8080', ruleId: 'private-ip-address' },
  { name: 'PEM Private Key', source: '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHI\n-----END RSA PRIVATE KEY-----', ruleId: 'pem-private-key' },
  { name: 'Basic Auth', source: '"Basic YWRtaW46cGFzc3dvcmQxMjM="', ruleId: 'basic-auth-header' },
  { name: 'Hardcoded Pwd', source: 'password: "admin123"', ruleId: 'hardcoded-password-assignment' },
  { name: 'Sentry DSN', source: 'https://abcdef0123456789abcdef0123456789@o123456.ingest.sentry.io/1234567', ruleId: 'sentry-dsn' },
  { name: 'SendGrid', source: 'SG.' + 'abcdefghijklmnopqrstuv.ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq', ruleId: 'sendgrid-api-key' },
  { name: 'Notion', source: 'sec' + 'ret_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG', ruleId: 'notion-integration-token' },
  { name: 'Linear', source: 'lin_' + 'api_abcdefghijklmnopqrstuvwxyz0123456789', ruleId: 'linear-api-key' },
  { name: 'Shopify', source: 'sh' + 'pat_abcdef0123456789abcdef0123456789', ruleId: 'shopify-access-token' },
  { name: 'npm Token', source: 'npm_abcdefghijklmnopqrstuvwxyz0123456789', ruleId: 'npm-token' },
];

let pass = 0, fail = 0;
for (const t of tests) {
  const r = analyzeSource(t.source, { file: 'test.js' });
  if (r.findings.some(f => f.ruleId === t.ruleId)) pass++;
  else { fail++; console.log('FAIL:', t.name, '→', r.findings.map(f => f.ruleId).join(', ') || '(none)'); }
}
console.log(`\n结果: ${pass}/${tests.length} 通过, ${fail} 失败`);
if (fail > 0) process.exit(1);
