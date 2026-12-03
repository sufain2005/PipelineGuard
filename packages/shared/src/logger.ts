const SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'AWS Access Key', regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'GitHub Token', regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b/g },
  { name: 'GitHub Fine-Grained Token', regex: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g },
  { name: 'OpenAI/Stripe/Anthropic Key', regex: /\b(sk|rk|pk)_(live|test|proj|ant)_[A-Za-z0-9_-]{16,}\b/g },
  { name: 'Slack Token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: 'JWT', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { name: 'Private Key Block', regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
  { name: 'Postgres/DB URL Credentials', regex: /(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/([^:\s/]+):([^@\s/]+)@/gi },
  { name: 'Bearer Token', regex: /Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi },
];

export function redactText(input: string): string {
  let output = input;
  for (const { name, regex } of SECRET_PATTERNS) {
    if (name === 'Postgres/DB URL Credentials') {
      output = output.replace(regex, '$1://$2:[REDACTED]@');
    } else if (name === 'Bearer Token') {
      output = output.replace(regex, 'Bearer [REDACTED]');
    } else if (name === 'Private Key Block') {
      output = output.replace(regex, '[REDACTED_PRIVATE_KEY]');
    } else {
      output = output.replace(regex, (match) => {
        if (match.length <= 8) return '[REDACTED]';
        return `${match.slice(0, 4)}...[REDACTED:${name}]`;
      });
    }
  }
  return output;
}

const SENSITIVE_KEY_RE = /^(password|secret|token|apiKey|api_key|privateKey|private_key|authorization|cookie|set-cookie|encryptionKey)$/i;

export function redactUnknown(value: unknown, depth = 0): unknown {
  if (depth > 8) return '[TRUNCATED]';
  if (typeof value === 'string') return redactText(value);
  if (Array.isArray(value)) return value.map((item) => redactUnknown(item, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = redactUnknown(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

export type LogLevel = 'info' | 'warn' | 'error';

export function logSafe(level: LogLevel, message: string, meta?: Record<string, unknown>): void {
  const entry = {
    ts: new Date().toISOString(),
    level,
    msg: redactText(message),
    ...(meta ? { meta: redactUnknown(meta) } : {}),
  };
  const line = JSON.stringify(entry);
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else {
    console.log(line);
  }
}
