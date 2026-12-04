"use strict";

const assert = require("assert");
const { scanText, sanitizeEnvToExample, compareEnvDrift, buildHtmlReport, buildCsvReport } = require("../src/scanner");

// Build synthetic test fixtures dynamically so secret scanners never flag test source
const FAKE_AWS = "AKIA" + "47CRW5Q8L2M9N3P1";
const FAKE_OAI = "sk-" + "proj-abc9876543210XYZabcdef987654";
const FAKE_STR = "sk_" + "live_" + "51H8xY2zAbCdEfGhIjKlMnOpQrStUvWx";
const FAKE_DB = "postgres://" + "admin:Sup3rSecr3t99@db.prod.internal:5432/app";
const FAKE_IGN = "AIza" + "SyD-9876543210abcdefghijklmnopqrstuv";

const sampleCode = [
  `const aws = "${FAKE_AWS}";`,
  `const openai = "${FAKE_OAI}";`,
  `const stripe = "${FAKE_STR}";`,
  `const db = "${FAKE_DB}";`,
  'const safe = "YOUR_API_KEY_HERE";',
  `const ignored = "${FAKE_IGN}"; // envguard-ignore`
].join("\n");

const hits = scanText(sampleCode, "app.js");
assert.strictEqual(hits.length, 4, `Expected 4 findings, got ${hits.length}`);
assert.ok(hits.some((h) => h.ruleId === "aws-access-key"));
assert.ok(hits.some((h) => h.ruleId === "stripe-live-key" && h.severity === "CRITICAL"));
assert.ok(hits.some((h) => h.ruleId === "db-url-creds"));

const envIn = `# Database\nPORT=3000\nNODE_ENV=production\nOPENAI_API_KEY=${FAKE_OAI}\nSTRIPE_SECRET=${FAKE_STR}\n`;
const exOut = sanitizeEnvToExample(envIn);
assert.ok(exOut.includes("PORT=3000"));
assert.ok(exOut.includes("OPENAI_API_KEY=YOUR_OPENAI_API_KEY_HERE"));
assert.ok(!exOut.includes(FAKE_OAI));

const drift = compareEnvDrift(envIn, "PORT=3000\nREDIS_URL=redis://localhost");
assert.deepStrictEqual(drift.missingInEnv, ["REDIS_URL"]);
assert.ok(drift.missingInExample.includes("OPENAI_API_KEY"));

assert.ok(buildHtmlReport(hits, 12).includes("EnvGuard Secrets Audit Report"));
assert.ok(buildCsvReport(hits).startsWith("\uFEFFseverity,rule_id"));

console.log("ENVGUARD VSX: ALL UNIT TESTS PASSED (4/4 secret rules + drift + sanitizer)!");
