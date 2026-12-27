const cp = require("child_process");
const path = require("path");
const vscode = require("vscode");

const SEV_MAP = {
  CRITICAL: vscode.DiagnosticSeverity.Error,
  HIGH: vscode.DiagnosticSeverity.Error,
  MEDIUM: vscode.DiagnosticSeverity.Warning,
  LOW: vscode.DiagnosticSeverity.Information,
  INFO: vscode.DiagnosticSeverity.Hint,
};

function runScan(diagnostics) {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) return;
  const root = folders[0].uri.fsPath;
  cp.execFile(
    "vibecodesecurity",
    ["scan", root, "--format", "json", "--no-sca", "--no-context", "--fail-on", "none"],
    { maxBuffer: 10 * 1024 * 1024 },
    (err, stdout) => {
      if (err && !stdout) return;
      let data;
      try {
        data = JSON.parse(stdout);
      } catch {
        return;
      }
      diagnostics.clear();
      const byFile = new Map();
      for (const f of data.findings || []) {
        const full = path.join(root, f.file);
        const line = Math.max(0, (f.line || 1) - 1);
        const range = new vscode.Range(line, 0, line, 200);
        const diag = new vscode.Diagnostic(
          range,
          `[${f.severity}] ${f.rule_id}: ${f.title} — ${f.fix}`,
          SEV_MAP[f.severity] ?? vscode.DiagnosticSeverity.Warning
        );
        diag.source = "vibecodesecurity";
        if (!byFile.has(full)) byFile.set(full, []);
        byFile.get(full).push(diag);
      }
      for (const [filePath, list] of byFile.entries()) {
        diagnostics.set(vscode.Uri.file(filePath), list);
      }
    }
  );
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection("vibecodesecurity");
  context.subscriptions.push(
    diagnostics,
    vscode.commands.registerCommand("vibecodesecurity.scanWorkspace", () => runScan(diagnostics)),
    vscode.workspace.onDidSaveTextDocument(() => runScan(diagnostics))
  );
  runScan(diagnostics);
}

module.exports = { activate, deactivate: () => {} };
