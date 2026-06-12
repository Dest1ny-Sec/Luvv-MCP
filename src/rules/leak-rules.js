// AegisScope MCP — 泄露/漏洞扫描规则库
// 从原扩展 rules/rules.js 提取，validate 函数保持不变

import {
  b64urlToStr, luhnOk, shannonEntropy, isPlaceholder,
  isDocumentationDomain, isReservedIp, isLikelyInternationalPhone,
  inCryptoContext, inSecuritySensitiveContext
} from '../utils/helpers.js';

export const RULES = [
  // ============ Cloud/SaaS 凭证 ============
  {
    id: 'aws-access-key-id', name: 'AWS Access Key ID',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/g,
    description: 'AWS 访问密钥 ID 格式精确匹配。',
    exploit: '`aws sts get-caller-identity` 立即验证账户/权限。',
    recommendation: 'IAM 控制台 deactivate 该 Key，审计 CloudTrail。',
    validate(ctx) {
      if (ctx.match.startsWith('ASIA') &&
          !/(?:x-amz-security-token|sessionToken|session_token)/i.test(ctx.source.slice(
            Math.max(0, ctx.offset - 500), Math.min(ctx.source.length, ctx.offset + 500)))) {
        return { confidence: 'likely', evidence: 'STS 临时凭证但未见配套 SessionToken' };
      }
      return null;
    }
  },
  {
    id: 'aws-secret-access-key', name: 'AWS Secret Access Key',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|secret_access_key|SecretAccessKey)["'\s:=]+["']?([A-Za-z0-9\/+=]{40})["']?/g,
    description: '与 AWS Access Key 配套的密钥本体。',
    exploit: '配合 Access Key ID 即可直接 sign API 请求。',
    recommendation: '立即吊销并轮换；前端绝不可硬编码。',
    validate(ctx) {
      if (isPlaceholder(ctx.captured)) return { drop: true };
      if (shannonEntropy(ctx.captured) < 4.0) return { drop: true };
      return null;
    }
  },
  {
    id: 'aliyun-accesskey-id', name: '阿里云 AccessKey ID',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\bLTAI(?:5t|4G|4F)[A-Za-z0-9]{12,20}\b/g,
    description: '阿里云 AccessKey ID（LTAI 前缀）。',
    exploit: '使用 aliyun-cli 验证；若搭配 Secret 可直接控制 ECS/OSS/RAM。',
    recommendation: 'RAM 控制台禁用 Key，迁至 STS 临时凭证。'
  },
  {
    id: 'tencent-secret-id', name: '腾讯云 SecretId',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\bAKID[A-Za-z0-9]{32,40}\b/g,
    description: '腾讯云 API SecretId。',
    exploit: '搭配 SecretKey 可调用 TencentCloud API。',
    recommendation: 'CAM 控制台禁用 Key。'
  },
  {
    id: 'gcp-api-key', name: 'Google API Key',
    category: 'secret', severity: 'high', confidence: 'confirmed',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    description: 'Google/Firebase API Key（39 字符精确格式）。',
    exploit: '调用未限制 referer 的 Google APIs 产生费用。',
    recommendation: 'GCP 控制台为 Key 配置 HTTP referer / IP 白名单。'
  },
  {
    id: 'gcp-oauth-token', name: 'Google OAuth Access Token',
    category: 'secret', severity: 'high', confidence: 'confirmed',
    regex: /\bya29\.[0-9A-Za-z_-]{30,}\b/g,
    description: 'Google OAuth 2.0 访问令牌。',
    exploit: '直接 Bearer Token 调用 Google APIs。',
    recommendation: '吊销 token 并审计 OAuth 授权应用。'
  },
  {
    id: 'azure-storage-conn', name: 'Azure Storage 连接字符串',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9]+;AccountKey=[A-Za-z0-9+\/=]{86,90}(?:;EndpointSuffix=[\w.]+)?/g,
    description: 'Azure 存储账户完整连接串。',
    exploit: '使用 Azure Storage Explorer 直接登录。',
    recommendation: '轮换 Account Key，改用 SAS 短期令牌。'
  },
  {
    id: 'stripe-secret-key', name: 'Stripe Secret Key',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{24,99}\b/g,
    description: 'Stripe 生产环境私钥。',
    exploit: '调用 Stripe API 创建/退款/导出客户付款数据。',
    recommendation: 'Dashboard 立即 roll key。',
    validate(ctx) {
      if (ctx.match.startsWith('sk_test_') || ctx.match.startsWith('rk_test_'))
        return { severity: 'medium', confidence: 'likely', evidence: '测试环境 Key' };
      return null;
    }
  },
  {
    id: 'sendgrid-api-key', name: 'SendGrid API Key',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
    description: 'SendGrid API Key。',
    exploit: '直接调用 SendGrid 发送任意邮件。',
    recommendation: 'Dashboard 删除该 Key 并轮换。'
  },
  {
    id: 'github-token', name: 'GitHub Token',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{36,255}\b/g,
    description: 'GitHub PAT / OAuth Token。',
    exploit: 'curl -H "Authorization: token ghp_xxx" https://api.github.com/user 验证身份。',
    recommendation: 'Settings > Developer settings 立即吊销。'
  },
  {
    id: 'gitlab-pat', name: 'GitLab Personal Access Token',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
    description: 'GitLab PAT。',
    exploit: '调用 GitLab API 读写仓库、CI 变量。',
    recommendation: '吊销并启用 IP 限制。'
  },
  {
    id: 'slack-token', name: 'Slack Token',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\bxox[abprs]-(?:\d+-){2,}[A-Za-z0-9]{24,40}\b/g,
    description: 'Slack Bot/User Token。',
    exploit: '调用 chat.postMessage、users.list 等 API。',
    recommendation: 'Slack App 控制台 revoke token。'
  },
  {
    id: 'slack-webhook', name: 'Slack Incoming Webhook',
    category: 'secret', severity: 'high', confidence: 'confirmed',
    regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,}/g,
    description: 'Slack 入站 Webhook URL。',
    exploit: 'POST JSON 即可向绑定频道发送任意消息。',
    recommendation: 'Slack App 删除该 Webhook。'
  },
  {
    id: 'discord-webhook', name: 'Discord Webhook',
    category: 'secret', severity: 'high', confidence: 'confirmed',
    regex: /https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/\d{15,}\/[\w-]{60,}/g,
    description: 'Discord Webhook URL。',
    exploit: 'POST 即可发消息/上传文件到目标频道。',
    recommendation: '服务器设置删除该 Webhook。'
  },
  {
    id: 'wechat-work-webhook', name: '企业微信 Webhook',
    category: 'secret', severity: 'high', confidence: 'confirmed',
    regex: /https:\/\/qyapi\.weixin\.qq\.com\/cgi-bin\/webhook\/send\?key=[A-Za-z0-9-]{25,80}/g,
    description: '企业微信机器人 Webhook URL。',
    exploit: '可向绑定群发送消息。',
    recommendation: '删除或轮换 Webhook key。'
  },
  {
    id: 'dingtalk-robot-webhook', name: '钉钉机器人 Webhook',
    category: 'secret', severity: 'high', confidence: 'confirmed',
    regex: /https:\/\/oapi\.dingtalk\.com\/robot\/send\?access_token=[a-f0-9]{50,90}/g,
    description: '钉钉机器人 Webhook。',
    exploit: '可向钉钉群发送任意消息。',
    recommendation: '重置 access_token，开启加签和关键词限制。'
  },
  {
    id: 'feishu-bot-webhook', name: '飞书机器人 Webhook',
    category: 'secret', severity: 'high', confidence: 'confirmed',
    regex: /https:\/\/open\.feishu\.cn\/open-apis\/bot\/v2\/hook\/[A-Za-z0-9-]{25,90}/g,
    description: '飞书机器人 Webhook URL。',
    exploit: '可向飞书群发送任意消息。',
    recommendation: '重置 Webhook，开启签名校验。'
  },
  {
    id: 'npm-token', name: 'npm Access Token',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
    description: 'npm 发布令牌。',
    exploit: '可发布恶意包到所属 scope（供应链攻击）。',
    recommendation: 'npmjs.com 立即 revoke。'
  },
  {
    id: 'openai-api-key', name: 'OpenAI API Key',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b/g,
    description: 'OpenAI API Key。',
    exploit: '调用 OpenAI API 产生费用和数据风险。',
    recommendation: '立即在 OpenAI 控制台撤销并轮换。'
  },
  {
    id: 'anthropic-api-key', name: 'Anthropic API Key',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    description: 'Anthropic API Key。',
    exploit: '携带 x-api-key 请求 Anthropic API。',
    recommendation: '立即 revoke 并改为服务端保存。'
  },
  {
    id: 'telegram-bot-token', name: 'Telegram Bot Token',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g,
    description: 'Telegram Bot Token。',
    exploit: '访问 https://api.telegram.org/bot<TOKEN>/getMe 验证。',
    recommendation: '通过 BotFather revoke 并重新生成。'
  },
  {
    id: 'huggingface-token', name: 'HuggingFace Access Token',
    category: 'secret', severity: 'high', confidence: 'confirmed',
    regex: /\bhf_[A-Za-z0-9]{30,}\b/g,
    description: 'HuggingFace 访问令牌。',
    exploit: '调用 HuggingFace API /whoami-v2 验证权限。',
    recommendation: 'Settings > Access Tokens 中撤销。'
  },
  {
    id: 'discord-bot-token', name: 'Discord Bot/User Token',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\b(?:mfa\.[A-Za-z0-9_-]{80,}|[MN][A-Za-z0-9_-]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,})\b/g,
    description: 'Discord Bot 或用户 Token。',
    exploit: '使用 Authorization 头访问 Discord API。',
    recommendation: 'Discord Developer Portal 轮换 Token。'
  },
  {
    id: 'sentry-dsn', name: 'Sentry DSN',
    category: 'secret', severity: 'low', confidence: 'confirmed',
    regex: /https:\/\/[A-Fa-f0-9]{16,64}@o\d+\.ingest\.sentry\.io\/\d+/g,
    description: 'Sentry DSN 暴露。',
    exploit: '可向 DSN 发送伪造事件污染错误日志。',
    recommendation: '确认 DSN 公开暴露可接受，配置速率限制。'
  },
  {
    id: 'notion-integration-token', name: 'Notion Integration Token',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\bsecret_[A-Za-z0-9]{43}\b/g,
    description: 'Notion 内部集成 Token。',
    exploit: '携带 Bearer Token 调用 Notion API。',
    recommendation: '立即 rotate/revoke。'
  },
  {
    id: 'linear-api-key', name: 'Linear API Key',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\blin_api_[A-Za-z0-9]{32,}\b/g,
    description: 'Linear API Key。',
    exploit: '调用 Linear GraphQL API。',
    recommendation: '立即撤销并重新生成。'
  },
  {
    id: 'shopify-access-token', name: 'Shopify Access Token',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\bshp(?:at|ss|ca|ua)_[a-fA-F0-9]{32}\b/g,
    description: 'Shopify Admin/Storefront Token。',
    exploit: '携带 X-Shopify-Access-Token 调用 Admin API。',
    recommendation: 'Shopify 后台撤销应用 Token。'
  },
  // ============ PEM 私钥 ============
  {
    id: 'pem-private-key', name: 'PEM 私钥块',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED |)PRIVATE KEY-----/g,
    description: '完整 PEM 格式私钥。',
    exploit: '直接用 openssl/ssh 加载即可签名/解密。',
    recommendation: '立即从代码中移除并轮换证书。',
    validate(ctx) {
      const after = ctx.source.slice(ctx.offset, Math.min(ctx.source.length, ctx.offset + 8192));
      const endRe = /-----END (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED |)PRIVATE KEY-----/;
      const m = endRe.exec(after);
      if (!m) return { drop: true };
      const body = after.slice(ctx.match.length, m.index);
      if (!/[A-Za-z0-9+\/=\s]{80,}/.test(body)) return { drop: true };
      return { evidence: '已校验 BEGIN/END 配对与 base64 内容' };
    }
  },
  // ============ 数据库连接串 ============
  {
    id: 'db-conn-string', name: '数据库连接串（含明文密码）',
    category: 'secret', severity: 'critical', confidence: 'confirmed',
    regex: /\b(?:mongodb(?:\+srv)?|mysql|postgres(?:ql)?|redis|amqp|mssql):\/\/([^:\s"'<>]+):([^@\s"'<>]{4,})@([A-Za-z0-9.\-]+(?::\d+)?)(?:\/[\w.-]*)?/g,
    description: 'URL 形式数据库连接串，含用户名+密码+主机。',
    exploit: '直接 psql / mongo 连接对应库。',
    recommendation: '密码不应出现在前端任何位置。',
    validate(ctx) {
      const pwd = ctx.match.match(/:\/\/[^:]+:([^@]+)@/)?.[1];
      if (!pwd || isPlaceholder(pwd)) return { drop: true };
      return null;
    }
  },
  // ============ JWT ============
  {
    id: 'jwt-token', name: 'JWT Token',
    category: 'secret', severity: 'medium', confidence: 'likely',
    regex: /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g,
    description: 'JWT，校验 alg、敏感载荷、过期时间。',
    exploit: '若 alg=none 可任意伪造。',
    recommendation: '强制 HS256/RS256；设置 exp。',
    validate(ctx) {
      const parts = ctx.match.split('.');
      const head = b64urlToStr(parts[0]);
      const body = b64urlToStr(parts[1]);
      let header, payload;
      try { header = JSON.parse(head); payload = JSON.parse(body); }
      catch { return { drop: true }; }
      const evidences = [];
      let severity = 'low', confidence = 'likely';
      if (header.alg && String(header.alg).toLowerCase() === 'none') {
        evidences.push('alg=none — 可任意伪造');
        severity = 'critical'; confidence = 'confirmed';
      }
      const sensitiveKeys = ['password', 'pwd', 'secret', 'private_key', 'apikey', 'api_key', 'ssn'];
      for (const k of Object.keys(payload || {})) {
        if (sensitiveKeys.includes(String(k).toLowerCase())) {
          evidences.push('payload 含敏感字段: ' + k);
          if (severity === 'low') severity = 'high';
          confidence = 'confirmed';
        }
      }
      if (payload && typeof payload.exp !== 'number') {
        evidences.push('无 exp — 永不过期');
        if (severity === 'low') severity = 'medium';
        confidence = 'confirmed';
      }
      if (!evidences.length) return { drop: true };
      return { severity, confidence, evidence: evidences.join('；') + ` | alg=${header.alg}` };
    }
  },
  // ============ 加解密漏洞 ============
  {
    id: 'aes-ecb-mode', name: 'AES ECB 模式',
    category: 'crypto-vuln', severity: 'high', confidence: 'confirmed',
    regex: /\b(?:mode\s*[:=]\s*CryptoJS\.mode\.ECB|"aes-(?:128|192|256)-ecb"|'aes-(?:128|192|256)-ecb')\b/g,
    description: 'AES ECB 模式相同明文块产生相同密文块。',
    exploit: '通过频率分析恢复明文结构。',
    recommendation: '改用 GCM（AEAD）或 CBC + 随机 IV + HMAC。'
  },
  {
    id: 'hardcoded-aes-key', name: '硬编码 AES 密钥',
    category: 'crypto-vuln', severity: 'critical', confidence: 'likely',
    regex: /(?:key|KEY|secretKey|aesKey|encryptKey|cryptoKey)\s*[:=]\s*(?:CryptoJS\.enc\.\w+\.parse\(\s*)?["']([A-Za-z0-9+\/=_\-]{16,64})["']/g,
    description: '位于加密调用上下文中的对称密钥字面量。',
    exploit: '直接复制密钥即可解密所有前端加密数据。',
    recommendation: '密钥不应硬编码在前端。',
    validate(ctx) {
      if (isPlaceholder(ctx.captured)) return { drop: true };
      if (shannonEntropy(ctx.captured) < 2.5) return { drop: true };
      if (!inCryptoContext(ctx.source, ctx.offset, ctx.match.length)) return { drop: true };
      return { evidence: 'key 位于实际加密调用 ±300 字符内' };
    }
  },
  {
    id: 'hardcoded-iv', name: '硬编码 IV / Nonce',
    category: 'crypto-vuln', severity: 'high', confidence: 'likely',
    regex: /\b(?:iv|IV|nonce)\s*[:=]\s*(?:CryptoJS\.enc\.\w+\.parse\(\s*)?["']([0-9a-fA-F]{16,64}|[A-Za-z0-9+\/=_\-]{12,32})["']/g,
    description: '加密 IV/Nonce 固定字面量。',
    exploit: '固定 IV → 同明文同密文，可重放。',
    recommendation: 'IV 必须使用 crypto.getRandomValues 随机生成。',
    validate(ctx) {
      if (!inCryptoContext(ctx.source, ctx.offset, ctx.match.length)) return { drop: true };
      if (/^(.)\1+$/.test(ctx.captured)) {
        return { confidence: 'confirmed', evidence: /^0+$/.test(ctx.captured) ? '全 0' : '全相同字符' + ' IV' };
      }
      if (isPlaceholder(ctx.captured)) return { drop: true };
      return null;
    }
  },
  {
    id: 'weak-md5-security', name: 'MD5 用于安全场景',
    category: 'crypto-vuln', severity: 'high', confidence: 'likely',
    regex: /\b(?:CryptoJS\.MD5|md5)\s*\(\s*([^)]{1,200})\)/g,
    description: 'MD5 抗碰撞已破。',
    exploit: '彩虹表/碰撞攻击可在分钟级恢复弱口令。',
    recommendation: '密码用 bcrypt/argon2/scrypt。',
    validate(ctx) {
      const arg = ctx.captured || '';
      if (!/(?:password|passwd|pwd|secret|token|sign|signature|key|salt|auth|hmac)/i.test(arg)) {
        return { drop: true };
      }
      return { evidence: '参数含安全敏感关键字' };
    }
  },
  {
    id: 'weak-cipher-des-rc4', name: '使用 DES / 3DES / RC4',
    category: 'crypto-vuln', severity: 'high', confidence: 'confirmed',
    regex: /\b(?:CryptoJS\.(?:DES|TripleDES|RC4|Rabbit)\.(?:encrypt|decrypt)|"des-ede3?-(?:cbc|ecb)"|'des-ede3?-(?:cbc|ecb)')\b/g,
    description: 'DES/3DES/RC4 均已淘汰。',
    exploit: '弱算法可在合理时间被破解。',
    recommendation: '统一替换为 AES-256-GCM。'
  },
  {
    id: 'math-random-as-crypto', name: 'Math.random 用作密码学随机',
    category: 'crypto-vuln', severity: 'high', confidence: 'confirmed',
    regex: /\b(?:key|iv|IV|nonce|salt|token|secret|sessionId|csrf)\s*=\s*(?:[^=;\n]{0,80}?)Math\.random\s*\(/gi,
    description: 'Math.random 是非密码学伪随机，输出可预测。',
    exploit: 'V8 xorshift128+ 可通过几个连续输出恢复状态。',
    recommendation: '使用 crypto.getRandomValues()。'
  },
  {
    id: 'eval-on-decrypted', name: 'eval 解密后内容',
    category: 'crypto-vuln', severity: 'critical', confidence: 'confirmed',
    regex: /\beval\s*\(\s*(?:[A-Za-z_$][\w$]*\.)?(?:decrypt|atob|JSON\.parse\s*\(\s*atob)/g,
    description: '解密/解码结果直接送入 eval。',
    exploit: '攻击者控制输入即可注入任意 JS 代码。',
    recommendation: '禁止 eval；解密后用 JSON.parse。'
  },
  // ============ PII ============
  {
    id: 'cn-id-card', name: '中国身份证号',
    category: 'pii', severity: 'high', confidence: 'likely',
    regex: /(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)/g,
    description: '18 位身份证号（校验位通过）。',
    exploit: '真实身份证号可用于钓鱼/社工。',
    recommendation: '前端不应硬编码真实身份证。',
    validate(ctx) {
      const id = ctx.captured.toUpperCase();
      const w = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
      const map = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];
      let s = 0;
      for (let i = 0; i < 17; i++) s += parseInt(id[i], 10) * w[i];
      if (map[s % 11] !== id[17]) return { drop: true };
      return { evidence: '校验位通过' };
    }
  },
  {
    id: 'cn-mobile-phone', name: '中国大陆手机号',
    category: 'pii', severity: 'medium', confidence: 'likely',
    regex: /(?<!\d)(1[3-9]\d{9})(?!\d)/g,
    description: '中国大陆 11 位手机号格式。',
    exploit: '可用于短信轰炸、撞库、钓鱼。',
    recommendation: '接口响应手机号应脱敏。',
    validate(ctx) {
      const seg = ctx.source.slice(Math.max(0, ctx.offset - 120), Math.min(ctx.source.length, ctx.offset + 120));
      if (/(?:example|demo|test|mock|placeholder|13800138000)/i.test(seg)) return { drop: true };
      if (!/(?:phone|mobile|tel|手机|电话|user|customer|member|account|contact)/i.test(seg))
        return { confidence: 'suspected' };
      return null;
    }
  },
  {
    id: 'email-address', name: '邮箱地址',
    category: 'pii', severity: 'low', confidence: 'likely',
    regex: /\b([A-Z0-9._%+-]{2,64}@[A-Z0-9.-]{2,180}\.[A-Z]{2,24})\b/gi,
    description: '源码中出现邮箱地址。',
    exploit: '可用于撞库、钓鱼、社工。',
    recommendation: '前端避免硬编码真实邮箱。',
    validate(ctx) {
      const mail = String(ctx.captured || '').toLowerCase();
      const host = mail.split('@')[1] || '';
      if (isDocumentationDomain(host)) return { drop: true };
      if (/^(?:support|service|help|admin|noreply|no-reply|info|contact)@/i.test(mail))
        return { confidence: 'suspected', evidence: '通用联系邮箱' };
      return null;
    }
  },
  {
    id: 'bank-card', name: '银行卡号（Luhn 通过）',
    category: 'pii', severity: 'medium', confidence: 'likely',
    regex: /(?<!\d)((?:62|4|5[1-5])\d{14,17})(?!\d)/g,
    description: '银行卡号且 Luhn 校验通过。',
    exploit: '真实卡号可用于欺诈交易。',
    recommendation: '前端禁止存放真实卡号。',
    validate(ctx) {
      if (!luhnOk(ctx.captured)) return { drop: true };
      return { evidence: 'Luhn 校验通过' };
    }
  },
  {
    id: 'public-ip-address', name: '公网 IP 地址',
    category: 'pii', severity: 'low', confidence: 'likely',
    regex: /\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b/g,
    description: '公网 IP 地址硬编码或泄露。',
    exploit: '可辅助资产定位、端口扫描。',
    recommendation: '避免在前端暴露源站/内部资产 IP。',
    validate(ctx) {
      if (isReservedIp(ctx.captured)) return { drop: true };
      const seg = ctx.source.slice(Math.max(0, ctx.offset - 120), Math.min(ctx.source.length, ctx.offset + 120));
      if (/(?:version|chunk|hash|rgba|rgb|color|matrix|translate3d)/i.test(seg)) return { drop: true };
      return null;
    }
  },
  {
    id: 'private-ip-address', name: '内网 IP 地址',
    category: 'exposure', severity: 'low', confidence: 'likely',
    regex: /\b((?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|127\.0\.0\.1))(?::\d{2,5})?\b/g,
    description: '内网、localhost 地址暴露。',
    exploit: '可辅助识别内网架构、SSRF 目标。',
    recommendation: '前端产物不应暴露内网地址。'
  },
  // ============ 硬编码凭证 ============
  {
    id: 'bearer-auth-token', name: 'Bearer 认证 Token',
    category: 'secret', severity: 'high', confidence: 'likely',
    regex: /["']Bearer\s+([A-Za-z0-9._~+\/=-]{20,500})["']/g,
    description: '硬编码 Bearer Token。',
    exploit: '直接放入 Authorization 请求头复用。',
    recommendation: 'Bearer Token 不应写入前端源码。',
    validate(ctx) {
      const token = ctx.captured;
      if (isPlaceholder(token)) return { drop: true };
      if (/^eyJ[A-Za-z0-9_-]+\./.test(token)) return { severity: 'critical', confidence: 'confirmed', evidence: 'Bearer 中包含 JWT 结构' };
      if (shannonEntropy(token) < 3.2) return { drop: true };
      return null;
    }
  },
  {
    id: 'basic-auth-header', name: 'Basic Auth 头（含凭证）',
    category: 'secret', severity: 'high', confidence: 'likely',
    regex: /["']Basic\s+([A-Za-z0-9+\/=]{16,})["']/g,
    description: 'Authorization: Basic <base64>，解码即为 user:pass。',
    exploit: 'echo <base64> | base64 -d 直接拿到明文凭证。',
    recommendation: '改为 Bearer Token + OAuth。',
    validate(ctx) {
      const dec = b64urlToStr(ctx.captured.replace(/-/g, '+').replace(/_/g, '/'));
      if (!dec || !dec.includes(':')) return { drop: true };
      const [u, p] = dec.split(':', 2);
      if (!u || !p || isPlaceholder(p)) return { drop: true };
      return { evidence: `解码后 user=${u}, pass.len=${p.length}` };
    }
  },
  {
    id: 'hardcoded-password-assignment', name: '硬编码密码/口令字段',
    category: 'hardcode', severity: 'high', confidence: 'likely',
    regex: /["']?(?:password|passwd|pwd|passphrase|loginPass|defaultPassword)["']?\s*[:=]\s*["']([^"'\s]{6,128})["']/gi,
    description: '源码中出现密码/口令字段字面量赋值。',
    exploit: '可用于尝试默认账号、测试环境后台。',
    recommendation: '移除硬编码密码，改为服务端配置。',
    validate(ctx) {
      const v = ctx.captured;
      if (isPlaceholder(v) || /^[*•]+$/.test(v)) return { drop: true };
      if (/^(?:123456|password|qwerty|admin123|root123|test123|demo123)$/i.test(v))
        return { severity: 'critical', confidence: 'confirmed', evidence: '常见弱口令硬编码' };
      if (shannonEntropy(v) < 2.3) return { confidence: 'suspected' };
      return null;
    }
  },
  {
    id: 'generic-secret-assignment', name: '通用密钥赋值（高熵字符串）',
    category: 'secret', severity: 'medium', confidence: 'suspected',
    regex: /["']?(?:secret|api[_-]?key|access[_-]?key|client[_-]?secret|app[_-]?secret|encrypt(?:ion)?[_-]?key|token)["']?\s*[:=]\s*["']([A-Za-z0-9_\-+\/=.]{20,128})["']/gi,
    description: '名为 secret/apiKey/token 的高熵赋值。',
    exploit: '需人工核实是否为真实凭证。',
    recommendation: '若属真实凭证立即吊销。',
    validate(ctx) {
      const v = ctx.captured;
      if (isPlaceholder(v)) return { drop: true };
      if (shannonEntropy(v) < 3.5) return { drop: true };
      if (/^[0-9a-f]{32,40}$/i.test(v)) return { drop: true };
      if (/^v\d+\./i.test(v)) return { drop: true };
      return null;
    }
  }
];

// ============ META 规则（元信息扫描，不进 findings）============
export const META_RULES = {
  cryptoLibs: [
    { name: 'CryptoJS',          regex: /\bCryptoJS\.(?:AES|DES|TripleDES|MD5|SHA\d+|HmacSHA\d+|enc|mode)\b/ },
    { name: 'JSEncrypt (RSA)',   regex: /\b(?:new\s+)?JSEncrypt\s*\(/ },
    { name: 'node-forge',        regex: /\bforge\.(?:cipher|pki|md|hmac|rsa)\b/ },
    { name: 'sm-crypto (国密)',  regex: /\b(?:sm2|sm3|sm4)\.(?:doEncrypt|doDecrypt|encrypt|decrypt|sign)\b/ },
    { name: 'Web Crypto API',    regex: /\bcrypto\.subtle\.(?:encrypt|decrypt|sign|verify|importKey|generateKey|digest)\b/ },
    { name: 'bcrypt.js',         regex: /\bbcrypt(?:js)?\.(?:hash|compare|genSalt)\b/ }
  ],
  cryptoAlgos: [
    { name: 'AES',          regex: /\b(?:aes[-_]?(?:128|192|256)?[-_]?(?:cbc|gcm|ctr|cfb|ofb|ecb)|AES\.(?:encrypt|decrypt))\b/i },
    { name: 'DES/3DES',     regex: /\b(?:DES|3DES|TripleDES|TDEA|des-ede3?-(?:cbc|ecb))\b/i },
    { name: 'RSA',          regex: /\b(?:RSA-?(?:OAEP|PSS|PKCS1)?|setPublicKey|setPrivateKey)\b/ },
    { name: 'MD5',          regex: /\b(?:CryptoJS\.MD5|md5)\s*\(/ },
    { name: 'SHA-2',        regex: /\b(?:SHA-?(?:256|384|512)|sha(?:256|384|512))\b/ },
    { name: 'HMAC',         regex: /\bHmac(?:SHA(?:1|256|384|512)|MD5)\b/ },
    { name: 'SM2/3/4 国密', regex: /\b(?:SM2|SM3|SM4|sm2|sm3|sm4)\b/ }
  ],
  bundlers: [
    { name: 'Webpack',   regex: /\b(?:__webpack_require__|webpackJsonp|webpackChunk|__webpack_modules__)\b/ },
    { name: 'Vite/Rollup', regex: /\b(?:__vitePreload|import\.meta\.env|System\.register)\b/ },
    { name: 'Next.js',    regex: /\b(?:__NEXT_DATA__|_next\/static|webpackChunk_N_E)\b/ },
    { name: 'Nuxt',       regex: /\b(?:__NUXT__|_nuxt\/|nuxt-link)\b/ },
    { name: 'Angular CLI', regex: /\b(?:ngDevMode|ngJitMode|zone\.js)\b/ }
  ],
  obfuscators: [
    { name: 'JavaScript Obfuscator', severity: 'medium', regex: /\b(?:_0x[a-f0-9]{4,}|String\.fromCharCode|atob\s*\(\s*['"][A-Za-z0-9+/=]{80,}['"])\b/ },
    { name: 'eval/Function 动态执行', severity: 'high',   regex: /\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent)/i },
    { name: 'Packer eval',          severity: 'high',   regex: /\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*d\s*\)/ }
  ],
  exposures: [
    { name: 'Source Map 引用',  severity: 'medium', regex: /\/\/[#@]\s*sourceMappingURL=\S+\.map\b/ },
    { name: 'console.log 残留', severity: 'info',   regex: /\bconsole\.(?:log|debug|trace)\s*\(/ },
    { name: 'TODO/FIXME 注释',  severity: 'info',   regex: /\/\/\s*(?:TODO|FIXME|XXX|HACK|BUG)\b/i },
    { name: 'Debug 模式开关',   severity: 'low',    regex: /\b(?:DEBUG|isDebug|__DEV__)\s*[:=]\s*(?:true|1|"true")\b/ }
  ],
  apiPatterns: [
    { name: 'URL/接口路径', regex: /["'`]((?:https?:)?\/\/[^"'`\s<>]+|\/(?:api|admin|auth|user|v\d+|graphql|oauth|pay|order|upload|download|internal|openapi|gateway)\/[^"'`\s<>]{1,240})["'`]/g },
    { name: '请求方法调用', regex: /\.(?:get|post|put|patch|delete|request)\s*\(\s*["'`]([^"'`]{2,240})["'`]/g }
  ]
};
