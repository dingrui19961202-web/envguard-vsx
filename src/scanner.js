"use strict";

/**
 * Pure zero-dependency secret leak detector & .env.example sanitizer for EnvGuard VSX.
 * 100% local execution; never sends code or credentials to external servers.
 */

const SECRET_RULES = [
  { id: "aws-access-key", name: "AWS Access Key ID", severity: "HIGH", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "openai-key", name: "OpenAI API Key", severity: "HIGH", re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: "anthropic-key", name: "Anthropic Claude API Key", severity: "HIGH", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { id: "google-api-key", name: "Google / Gemini API Key", severity: "HIGH", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "stripe-live-key", name: "Stripe Live Secret Key", severity: "CRITICAL", re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/g },
  { id: "github-pat", name: "GitHub Personal Access Token", severity: "HIGH", re: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { id: "cloudflare-token", name: "Cloudflare API Token", severity: "HIGH", re: /\bcfut_[A-Za-z0-9_-]{24,}\b/g },
  { id: "creem-key", name: "Creem Payment API Key", severity: "HIGH", re: /\bcreem_[A-Za-z0-9]{16,}\b/g },
  { id: "slack-token", name: "Slack Bot/User Token", severity: "HIGH", re: /\bxox[baprs]-[0-9A-Za-z-]{10,48}\b/g },
  { id: "sendgrid-key", name: "SendGrid API Key", severity: "HIGH", re: /\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/g },
  { id: "twilio-key", name: "Twilio API Key", severity: "MEDIUM", re: /\bSK[0-9a-fA-F]{32}\b/g },
  { id: "supabase-jwt", name: "Supabase / Hardcoded JWT", severity: "MEDIUM", re: /\beyJhbGciOi[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{15,}\b/g },
  { id: "private-key", name: "PEM Private Key Block", severity: "CRITICAL", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g },
  { id: "db-url-creds", name: "Database URL with Embedded Password", severity: "HIGH", re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s"'`]+:[^@\s"'`]{4,}@[^\s"'`]+/gi },
  { id: "generic-secret", name: "Hardcoded Secret Assignment", severity: "MEDIUM", re: /\b(?:API_KEY|API_SECRET|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|DB_PASSWORD|CLIENT_SECRET)\s*[:=]\s*["']([A-Za-z0-9/+_.=-]{16,})["']/gi }
];

const PLACEHOLDER_RE = /(?:your[_-]?|example|placeholder|changeme|dummy|test[_-]?key|xxxx|123456|replace[_-]?me|sample)/i;

function maskSecret(s) {
  const str = String(s || "");
  if (str.length <= 8) return "****";
  return str.slice(0, 4) + "••••" + str.slice(-4);
}

function scanText(text, filename = "") {
  const findings = [];
  const lines = String(text || "").split(/\r?\n/);
  for (let li = 0; li < lines.length; li++) {
    const line = lines[li];
    if (!line.trim() || line.trim().startsWith("// envguard-ignore") || line.includes("envguard-ignore")) continue;
    for (const rule of SECRET_RULES) {
      rule.re.lastIndex = 0;
      let m;
      while ((m = rule.re.exec(line)) !== null) {
        const matched = m[0];
        if (PLACEHOLDER_RE.test(matched)) continue;
        findings.push({
          file: filename,
          line: li + 1,
          col: m.index,
          length: matched.length,
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          preview: maskSecret(matched)
        });
      }
    }
  }
  return findings;
}

function parseEnvKeys(text) {
  const keys = new Set();
  for (const raw of String(text || "").split(/\r?\n/)) {
    const m = raw.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (m) keys.add(m[1]);
  }
  return keys;
}

function sanitizeEnvToExample(envText) {
  const out = [];
  for (const raw of String(envText || "").split(/\r?\n/)) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      out.push(raw);
      continue;
    }
    const m = raw.match(/^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$/);
    if (!m) {
      out.push(raw);
      continue;
    }
    const [, prefix, key, eq, val] = m;
    const lowerKey = key.toLowerCase();
    const isSensitive = /(secret|key|token|pass|pwd|auth|cred|private|dsn|url|webhook|cert|jwt|cookie|salt)/i.test(lowerKey);
    const cleanVal = val.trim();
    if (!cleanVal) {
      out.push(`${prefix}${key}${eq}`);
    } else if (!isSensitive && /^(true|false|\d+|development|production|staging|localhost|3000|8080|8000|5173)$/i.test(cleanVal.replace(/^["']|["']$/g, ""))) {
      out.push(`${prefix}${key}${eq}${cleanVal}`);
    } else {
      out.push(`${prefix}${key}${eq}YOUR_${key}_HERE`);
    }
  }
  return out.join("\n");
}

function compareEnvDrift(envText, exampleText) {
  const envKeys = parseEnvKeys(envText);
  const exKeys = parseEnvKeys(exampleText);
  return {
    missingInEnv: Array.from(exKeys).filter((k) => !envKeys.has(k)),
    missingInExample: Array.from(envKeys).filter((k) => !exKeys.has(k))
  };
}

function buildHtmlReport(findings, scannedFiles, opts = {}) {
  const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = findings.map((f) =>
    `<tr><td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></td><td>${esc(f.ruleName)}</td><td><code>${esc(f.file)}:${f.line}</code></td><td><code>${esc(f.preview)}</code></td></tr>`
  ).join("");
  const totalFindings = typeof opts.totalFindings === "number" ? opts.totalFindings : findings.length;
  const ctaHtml = opts.pro ? "" : `
  <div class="cta">
    <div>
      <strong>${totalFindings > findings.length ? `Showing ${findings.length} of ${totalFindings} findings — ` : ""}Automate Leak Prevention in Git &amp; CI</strong>
      <p>Unlock unlimited workspace audit exports (HTML/CSV), 1-click Git pre-commit secret blocker, and all 9 TableSnap Studio AI/Security tools (5 devices).</p>
    </div>
    <a class="btn" href="${esc(opts.checkoutUrl || "https://tablesnap-license.tablesnap-studio.workers.dev/buy?src=envguard")}">Unlock Pro — $9.99 Lifetime (67% Off)</a>
  </div>`;
  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"/><title>EnvGuard Security Audit Report</title><style>
  body{font-family:-apple-system,Segoe UI,sans-serif;background:#0f172a;color:#f1f5f9;max-width:960px;margin:32px auto;padding:0 20px}
  h1{margin-bottom:6px}p.meta{color:#94a3b8;margin-bottom:20px}
  table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:10px;overflow:hidden}
  th,td{padding:10px 12px;border-bottom:1px solid #334155;text-align:left;font-size:13px}
  th{background:#020617;color:#38bdf8}.sev{padding:2px 8px;border-radius:99px;font-weight:700;font-size:11px}
  .CRITICAL{background:#dc2626;color:#fff}.HIGH{background:#ea580c;color:#fff}.MEDIUM{background:#ca8a04;color:#0f172a}
  .cta{margin-top:20px;background:linear-gradient(135deg,#0f2942,#1e1b4b);border:1px solid #38bdf8;border-radius:10px;padding:16px 18px;display:flex;align-items:center;justify-content:space-between;gap:16px}
  .cta p{margin:4px 0 0;color:#cbd5e1;font-size:12.5px}
  .btn{background:#38bdf8;color:#020617;text-decoration:none;font-weight:700;padding:10px 16px;border-radius:8px;white-space:nowrap;font-size:13px}
  </style></head><body><h1>EnvGuard Secrets Audit Report</h1><p class="meta">Scanned ${scannedFiles} files locally · ${totalFindings} potential secret(s) detected · Generated by TableSnap Studio (tablesnappro.xyz)</p>
  <table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Masked Preview</th></tr></thead><tbody>${rows || '<tr><td colspan="4">No exposed secrets detected!</td></tr>'}</tbody></table>${ctaHtml}</body></html>`;
}

function buildCsvReport(findings) {
  const esc = (v) => { const s = String(v ?? ""); return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  return "\uFEFF" + ["severity,rule_id,rule_name,file,line,masked_preview", ...findings.map((f) =>
    [f.severity, f.ruleId, f.ruleName, f.file, f.line, f.preview].map(esc).join(",")
  )].join("\r\n");
}

module.exports = {
  SECRET_RULES,
  scanText,
  parseEnvKeys,
  sanitizeEnvToExample,
  compareEnvDrift,
  buildHtmlReport,
  buildCsvReport
};
