"use strict";

const os = require("os");

const LICENSE_API_BASE = "https://tablesnap-license.tablesnap-studio.workers.dev";
const CHECKOUT_URL = "https://tablesnap-license.tablesnap-studio.workers.dev/buy?src=envguard";
const STORAGE_KEY = "envguard.pro.license";

function isPro(context) {
  return Boolean((context.globalState.get(STORAGE_KEY) || {}).active);
}

async function activateLicense(context, key) {
  const cleanKey = String(key || "").trim();
  if (!cleanKey) return { active: false, error: "Please enter a license key." };
  const resp = await fetch(`${LICENSE_API_BASE}/activate`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "User-Agent": "EnvGuardVSX/1.0.0" },
    body: JSON.stringify({ key: cleanKey, instance_name: `IDE-EnvGuard-${os.hostname()}`.slice(0, 64) })
  });
  const data = await resp.json().catch(() => ({}));
  if (resp.ok && data.active) {
    await context.globalState.update(STORAGE_KEY, { active: true, key: cleanKey, instance_id: data.instance_id || "", activatedAt: Date.now() });
    return { active: true };
  }
  return { active: false, error: data.error || "Invalid license key." };
}

module.exports = { CHECKOUT_URL, isPro, activateLicense };
