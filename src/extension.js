"use strict";

const vscode = require("vscode");
const fs = require("fs");
const path = require("path");
const { scanText, sanitizeEnvToExample, compareEnvDrift, buildHtmlReport, buildCsvReport } = require("./scanner");
const { CHECKOUT_URL, isPro, activateLicense } = require("./license");

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", "__pycache__", "vendor", ".venv", "venv"]);
const MAX_FILE_BYTES = 512 * 1024;

async function promptPro(reason) {
  const pick = await vscode.window.showInformationMessage(
    `${reason} Early-bird $9.99 lifetime (67% off $29.99) unlocks unlimited workspace reports, Git pre-commit secret blocker & all 9 TableSnap Studio tools (5 devices).`,
    "Unlock All 9 Tools ($9.99)",
    "Activate License Key"
  );
  if (pick === "Unlock All 9 Tools ($9.99)") vscode.env.openExternal(vscode.Uri.parse(CHECKOUT_URL));
  else if (pick === "Activate License Key") vscode.commands.executeCommand("envguard.activateLicense");
}

function updateDiagnostics(doc, diagCol) {
  if (!doc || doc.uri.scheme !== "file") return [];
  const base = path.basename(doc.fileName);
  if (base === ".env" || base.startsWith(".env.local") || base.endsWith(".lock")) {
    diagCol.delete(doc.uri);
    return [];
  }
  const findings = scanText(doc.getText(), path.basename(doc.fileName));
  const diags = findings.map((f) => {
    const range = new vscode.Range(f.line - 1, f.col, f.line - 1, f.col + f.length);
    const sev = f.severity === "CRITICAL" || f.severity === "HIGH"
      ? vscode.DiagnosticSeverity.Error
      : vscode.DiagnosticSeverity.Warning;
    const d = new vscode.Diagnostic(range, `EnvGuard [${f.severity}]: Possible ${f.ruleName} (${f.preview}). Move to .env or add '// envguard-ignore'.`, sev);
    d.source = "EnvGuard";
    return d;
  });
  diagCol.set(doc.uri, diags);
  return findings;
}

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, out);
    else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if ([".js", ".ts", ".jsx", ".tsx", ".py", ".go", ".rs", ".java", ".rb", ".php", ".json", ".yml", ".yaml", ".toml", ".sh", ".ps1", ".env", ".txt", ".md"].includes(ext) || entry.name.startsWith(".env")) {
        const st = fs.statSync(full);
        if (st.size <= MAX_FILE_BYTES) out.push(full);
      }
    }
  }
  return out;
}

const PRECOMMIT_HOOK = `#!/bin/sh
# Installed by EnvGuard (https://tablesnappro.xyz) — blocks accidental API key commits
STAGED=$(git diff --cached --name-only --diff-filter=ACM)
[ -z "$STAGED" ] && exit 0
PATTERN='(AKIA[0-9A-Z]{16}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(proj-)?[A-Za-z0-9_-]{24,}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9a-zA-Z]{24,}|ghp_[A-Za-z0-9]{36}|cfut_[A-Za-z0-9_-]{24,}|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY)'
FOUND=0
for f in $STAGED; do
  if [ "$f" = ".env" ] || [ "$f" = ".env.local" ] || [ "$f" = ".env.production" ]; then
    echo "EnvGuard BLOCKED: Never commit $f!"
    FOUND=1
  elif git show ":$f" 2>/dev/null | grep -Eq "$PATTERN"; then
    echo "EnvGuard BLOCKED: Possible hardcoded secret detected in staged file: $f"
    FOUND=1
  fi
done
if [ "$FOUND" -eq 1 ]; then
  echo "Commit aborted by EnvGuard. Move secrets into .env or use git commit --no-verify to override."
  exit 1
fi
exit 0
`;

function activate(context) {
  const diagCol = vscode.languages.createDiagnosticCollection("envguard");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 94);
  statusBar.command = "envguard.openMenu";
  statusBar.text = "$(shield) EnvGuard";
  statusBar.tooltip = "EnvGuard — Click to scan workspace, sync .env.example, or install Git pre-commit blocker";
  statusBar.show();
  context.subscriptions.push(diagCol, statusBar);

  function evaluateAndBadge(doc) {
    const findings = updateDiagnostics(doc, diagCol);
    if (!doc || doc.uri.scheme !== "file") {
      statusBar.text = "$(shield) EnvGuard";
      statusBar.backgroundColor = undefined;
      return findings;
    }
    if (findings.length === 0) {
      statusBar.text = "$(shield) EnvGuard: Clean";
      statusBar.backgroundColor = undefined;
    } else {
      statusBar.text = `$(warning) EnvGuard: ${findings.length} leak${findings.length === 1 ? "" : "s"}`;
      statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.errorBackground");
    }
    return findings;
  }

  if (vscode.window.activeTextEditor) evaluateAndBadge(vscode.window.activeTextEditor.document);
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => evaluateAndBadge(doc)),
    vscode.workspace.onDidSaveTextDocument((doc) => evaluateAndBadge(doc)),
    vscode.window.onDidChangeActiveTextEditor((ed) => ed && evaluateAndBadge(ed.document))
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("envguard.openMenu", async () => {
      const pro = isPro(context);
      const items = [
        { label: "$(search) Scan Active File for Secrets", cmd: "envguard.scanActiveFile" },
        { label: "$(checklist) Full Workspace Security Audit & Report", cmd: "envguard.scanWorkspace" },
        { label: "$(sync) Sync .env -> .env.example (Strip Secrets)", cmd: "envguard.syncEnvExample" },
        { label: `$(git-commit) Install Git Pre-Commit Secret Blocker${pro ? "" : " (Pro)"}`, cmd: "envguard.installPreCommit" }
      ];
      if (!pro) {
        items.push({ label: "$(sparkle) Unlock All 9 Studio Tools — $9.99 Lifetime (67% Off)", url: CHECKOUT_URL });
        items.push({ label: "$(key) Activate Pro License Key", cmd: "envguard.activateLicense" });
      }
      const pick = await vscode.window.showQuickPick(items, { placeHolder: "EnvGuard — 100% Local Secrets & Leak Protection" });
      if (!pick) return;
      if (pick.url) vscode.env.openExternal(vscode.Uri.parse(pick.url));
      else if (pick.cmd) vscode.commands.executeCommand(pick.cmd);
    }),

    vscode.commands.registerCommand("envguard.scanActiveFile", () => {
      const ed = vscode.window.activeTextEditor;
      if (!ed) return vscode.window.showWarningMessage("EnvGuard: Open a file first.");
      const findings = scanText(ed.document.getText(), path.basename(ed.document.fileName));
      updateDiagnostics(ed.document, diagCol);
      if (!findings.length) vscode.window.showInformationMessage("EnvGuard: Clean! 0 hardcoded secrets detected in active file.");
      else if (!isPro(context)) {
        vscode.window.showWarningMessage(
          `EnvGuard: Detected ${findings.length} potential secret(s) in ${path.basename(ed.document.fileName)}. Check Problems panel.`,
          "Block Future Leaks ($9.99 Pro)",
          "Scan Workspace"
        ).then((pick) => {
          if (pick === "Block Future Leaks ($9.99 Pro)") vscode.env.openExternal(vscode.Uri.parse(CHECKOUT_URL));
          else if (pick === "Scan Workspace") vscode.commands.executeCommand("envguard.scanWorkspace");
        });
      } else {
        vscode.window.showWarningMessage(`EnvGuard: Detected ${findings.length} potential secret(s) in ${path.basename(ed.document.fileName)}. Check Problems panel.`);
      }
    }),

    vscode.commands.registerCommand("envguard.syncEnvExample", async (uri) => {
      try {
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        const envPath = uri?.fsPath || (root ? path.join(root, ".env") : "");
        if (!envPath || !fs.existsSync(envPath)) {
          return vscode.window.showErrorMessage("EnvGuard: Could not find .env file. Right-click your .env file to sync.");
        }
        const envText = fs.readFileSync(envPath, "utf8");
        const examplePath = path.join(path.dirname(envPath), ".env.example");
        let driftMsg = "";
        if (fs.existsSync(examplePath)) {
          const drift = compareEnvDrift(envText, fs.readFileSync(examplePath, "utf8"));
          driftMsg = ` (Synced ${drift.missingInExample.length} new key(s) into .env.example; ${drift.missingInEnv.length} key(s) missing in .env)`;
        }
        fs.writeFileSync(examplePath, sanitizeEnvToExample(envText), "utf8");
        const doc = await vscode.workspace.openTextDocument(examplePath);
        await vscode.window.showTextDocument(doc, vscode.ViewColumn.Beside);
        vscode.window.showInformationMessage(`EnvGuard: Updated .env.example with all secrets stripped${driftMsg}.`);
      } catch (e) {
        vscode.window.showErrorMessage(`EnvGuard: ${e.message}`);
      }
    }),

    vscode.commands.registerCommand("envguard.scanWorkspace", async () => {
      const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
      if (!root) return vscode.window.showErrorMessage("EnvGuard: Open a workspace folder first.");
      const files = walkFiles(root);
      const all = [];
      for (const f of files) {
        const rel = path.relative(root, f);
        if (path.basename(f) === ".env" || path.basename(f).startsWith(".env.local")) continue;
        try { all.push(...scanText(fs.readFileSync(f, "utf8"), rel)); } catch {}
      }
      const pro = isPro(context);
      const shown = pro ? all : all.slice(0, 5);
      const panel = vscode.window.createWebviewPanel("envguardAudit", "EnvGuard Workspace Audit", vscode.ViewColumn.Beside, { enableScripts: false });
      panel.webview.html = buildHtmlReport(shown, files.length, { pro, totalFindings: all.length, checkoutUrl: CHECKOUT_URL });

      if (!pro && all.length > 5) {
        promptPro(`Found ${all.length} potential secrets across ${files.length} files (Free view shows first 5).`);
        return;
      }
      if (pro) {
        const act = await vscode.window.showInformationMessage(
          `EnvGuard: Scanned ${files.length} files — ${all.length} finding(s). Export compliance report?`,
          "Export HTML Report", "Export CSV"
        );
        if (act === "Export HTML Report") {
          const uri = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.file(path.join(root, "envguard-audit.html")), filters: { HTML: ["html"] } });
          if (uri) fs.writeFileSync(uri.fsPath, buildHtmlReport(all, files.length), "utf8");
        } else if (act === "Export CSV") {
          const uri = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.file(path.join(root, "envguard-audit.csv")), filters: { CSV: ["csv"] } });
          if (uri) fs.writeFileSync(uri.fsPath, buildCsvReport(all), "utf8");
        }
      } else {
        const pick = await vscode.window.showInformationMessage(
          `EnvGuard: Scanned ${files.length} files — ${all.length} finding(s).`,
          "Add Git Pre-Commit Blocker & Reports ($9.99)"
        );
        if (pick) vscode.env.openExternal(vscode.Uri.parse(CHECKOUT_URL));
      }
    }),

    vscode.commands.registerCommand("envguard.installPreCommit", async () => {
      if (!isPro(context)) return promptPro("Automated Git Pre-Commit Secret Blocker installation is a Pro feature.");
      const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
      if (!root || !fs.existsSync(path.join(root, ".git"))) {
        return vscode.window.showErrorMessage("EnvGuard: No .git repository found in workspace root.");
      }
      const hooksDir = path.join(root, ".git", "hooks");
      fs.mkdirSync(hooksDir, { recursive: true });
      const hookPath = path.join(hooksDir, "pre-commit");
      fs.writeFileSync(hookPath, PRECOMMIT_HOOK, { mode: 0o755 });
      vscode.window.showInformationMessage("EnvGuard: Installed local Git pre-commit secret blocker at .git/hooks/pre-commit!");
    }),

    vscode.commands.registerCommand("envguard.activateLicense", async () => {
      if (isPro(context)) return vscode.window.showInformationMessage("EnvGuard Pro is already active!");
      const key = await vscode.window.showInputBox({ prompt: "Enter TableSnap Studio Pro License Key", placeHolder: "XXXX-XXXX-XXXX-XXXX", ignoreFocusOut: true });
      if (!key) return;
      const res = await activateLicense(context, key);
      if (res.active) vscode.window.showInformationMessage("EnvGuard Pro activated! Full workspace audit, report exports & Git pre-commit hook unlocked.");
      else {
        const pick = await vscode.window.showErrorMessage(`Activation failed: ${res.error}`, "Get Studio All-Access ($9.99)");
        if (pick) vscode.env.openExternal(vscode.Uri.parse(CHECKOUT_URL));
      }
    })
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
