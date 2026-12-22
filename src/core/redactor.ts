import type { RedactionConfig, RedactionResult, RedactionSpan, RedactionType } from './types.ts';

export class RedactionSession {
  private readonly config: RedactionConfig;
  private readonly dicts: Record<RedactionType, Map<string, string>> = {
    ip: new Map(),
    phone: new Map(),
    email: new Map(),
    idCard: new Map(),
    token: new Map(),
    secret: new Map(),
    internalDomain: new Map(),
  };

  readonly countsByType: Record<RedactionType, number> = {
    ip: 0,
    phone: 0,
    email: 0,
    idCard: 0,
    token: 0,
    secret: 0,
    internalDomain: 0,
  };

  constructor(config: RedactionConfig) {
    this.config = config;
  }

  private placeholder(type: RedactionType, rawValue: string, label: string): string {
    this.countsByType[type]++;
    if (!this.config.pseudonymize) {
      return `[REDACTED_${label}]`;
    }
    const dict = this.dicts[type];
    let existing = dict.get(rawValue);
    if (!existing) {
      existing = `[${label}#${dict.size + 1}]`;
      dict.set(rawValue, existing);
    }
    return existing;
  }

  redact(input: string, collectSpans = false): RedactionResult {
    if (!input) {
      return {
        text: '',
        totalRedactions: 0,
        countsByType: { ...this.countsByType },
        spans: [],
      };
    }

    const beforeTotal = this.getTotal();
    const localCounts: Record<RedactionType, number> = {
      ip: 0,
      phone: 0,
      email: 0,
      idCard: 0,
      token: 0,
      secret: 0,
      internalDomain: 0,
    };

    const bump = (type: RedactionType, value: string, label: string): string => {
      localCounts[type]++;
      return this.placeholder(type, value, label);
    };

    let out = input;

    // 1. Secrets & credentials (run BEFORE tokens/IPs so DSN passwords are cleanly caught)
    if (this.config.secrets) {
      // JDBC / URL user:pass@host
      out = out.replace(
        /((?:postgres(?:ql)?|mysql|redis|mongodb|amqp|jdbc:[a-z]+):\/\/[^:\s/@]+:)([^@\s"'<>]+)(@)/gi,
        (_m, prefix: string, pass: string, at: string) => `${prefix}${bump('secret', pass, 'PWD')}${at}`,
      );
      // Key/value secrets: password=..., secret=..., api_key=..., accessKeySecret=...
      out = out.replace(
        /\b((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key(?:[_-]?secret)?|client[_-]?secret|private[_-]?key|app[_-]?secret|x-api-key)\s*["']?\s*[:=]\s*["']?)([^\s"',;}\]]{4,})/gi,
        (match, prefix: string, val: string) => {
          if (val.startsWith('[REDACTED') || /^\[[A-Z]+#\d+\]$/.test(val)) return match;
          return `${prefix}${bump('secret', val, 'SECRET')}`;
        },
      );
      // Cloud / LLM / GitHub keys
      out = out.replace(
        /\b((?:LTAI|AKIA|ASIA)[0-9A-Za-z]{16,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{18,})\b/g,
        (match) => bump('secret', match, 'APIKEY'),
      );
    }

    // 2. JWT, Bearer tokens, Cookies, Authorization headers
    if (this.config.tokens) {
      // JWT: eyJ... . ... . ...
      out = out.replace(
        /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g,
        (match) => bump('token', match, 'JWT'),
      );
      // Bearer token
      out = out.replace(
        /\b(Bearer\s+)([A-Za-z0-9._~+/=-]{12,})/gi,
        (match, prefix: string, tok: string) => {
          if (tok.startsWith('[REDACTED') || /^\[JWT#\d+\]$/.test(tok)) return match;
          return `${prefix}${bump('token', tok, 'TOKEN')}`;
        },
      );
      // Cookie / Authorization / token= / access_token=
      out = out.replace(
        /\b((?:authorization|cookie|set-cookie|access[_-]?token|refresh[_-]?token|session[_-]?id|sid)\s*["']?\s*[:=]\s*["']?)([^\s"';}\]]{10,})/gi,
        (match, prefix: string, val: string) => {
          if (val.startsWith('[REDACTED') || /^\[(?:JWT|TOKEN|PWD|SECRET)#\d+\]$/.test(val)) return match;
          return `${prefix}${bump('token', val, 'TOKEN')}`;
        },
      );
    }

    // 3. Emails
    if (this.config.emails) {
      out = out.replace(
        /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
        (match) => bump('email', match.toLowerCase(), 'EMAIL'),
      );
    }

    // 4. Chinese 18-digit Resident ID Card (strict birth year + checksum shape)
    if (this.config.idCards) {
      out = out.replace(
        /(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)/g,
        (match) => bump('idCard', match.toUpperCase(), 'IDCARD'),
      );
    }

    // 5. Chinese mainland mobile numbers (13x-19x, 11 digits)
    if (this.config.phones) {
      out = out.replace(
        /(?<!\d)(?:\+?86[- ]?)?(1[3-9]\d{9})(?!\d)/g,
        (match) => bump('phone', match.replace(/\D/g, ''), 'PHONE'),
      );
    }

    // 6. IPv4 addresses (valid 0-255 octets, skip loopback? keep 127.0.0.1 unredacted? Redact non-0.0.0.0 real IPs)
    if (this.config.ips) {
      out = out.replace(
        /\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b/g,
        (match, _ip: string, offset: number, full: string) => {
          // Avoid redacting version strings like "v1.2.3.4"
          const prevChar = offset > 0 ? full[offset - 1] : '';
          if (prevChar === 'v' || prevChar === 'V') return match;
          return bump('ip', match, 'IP');
        },
      );
    }

    // 7. Optional internal domain masking
    if (this.config.internalDomains) {
      out = out.replace(
        /\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.(?:internal|local|lan|corp|svc\.cluster\.local|ts\.net)\b/gi,
        (match) => bump('internalDomain', match.toLowerCase(), 'HOST'),
      );
    }

    const spans: RedactionSpan[] = [];
    if (collectSpans) {
      const markerRe = /\[(?:REDACTED_[A-Z]+|(?:IP|PHONE|EMAIL|IDCARD|TOKEN|JWT|SECRET|PWD|APIKEY|HOST)#\d+)\]/g;
      let m: RegExpExecArray | null;
      while ((m = markerRe.exec(out)) !== null) {
        const label = m[0];
        let type: RedactionType = 'secret';
        if (label.includes('IP')) type = 'ip';
        else if (label.includes('PHONE')) type = 'phone';
        else if (label.includes('EMAIL')) type = 'email';
        else if (label.includes('IDCARD')) type = 'idCard';
        else if (label.includes('TOKEN') || label.includes('JWT')) type = 'token';
        else if (label.includes('HOST')) type = 'internalDomain';
        spans.push({ start: m.index, end: m.index + label.length, type, replacement: label });
      }
    }

    return {
      text: out,
      totalRedactions: this.getTotal() - beforeTotal,
      countsByType: localCounts,
      spans,
    };
  }

  getTotal(): number {
    return (
      this.countsByType.ip +
      this.countsByType.phone +
      this.countsByType.email +
      this.countsByType.idCard +
      this.countsByType.token +
      this.countsByType.secret +
      this.countsByType.internalDomain
    );
  }
}

export function redactText(text: string, config: RedactionConfig): RedactionResult {
  const session = new RedactionSession(config);
  return session.redact(text, true);
}
