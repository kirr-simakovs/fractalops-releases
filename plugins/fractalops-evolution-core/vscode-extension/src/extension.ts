// Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
import * as vscode from "vscode";
import { execFile } from "child_process";
import * as path from "path";

function runLocalScript(scriptName: string, args: string[], output: vscode.OutputChannel): void {
  const folder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || ".";
  const scriptPath = path.join(__dirname, "..", "..", "core", "scripts", scriptName);
  output.show(true);
  output.appendLine(`[FractalOps Local Core | Zero-Egress] Running ${scriptName} on ${folder}...`);
  execFile(
    "python3",
    ["-B", scriptPath, "--path", folder, ...args],
    { env: { ...process.env, FOPS_OFFLINE_ONLY: "1" }, timeout: 20000 },
    (err, stdout, stderr) => {
      if (err) {
        output.appendLine(`[ERROR] ${err.message}`);
        if (stderr) output.appendLine(stderr);
        return;
      }
      output.appendLine(stdout);
    }
  );
}

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel("FractalOps Evolution");
  context.subscriptions.push(
    vscode.commands.registerCommand("fractalops.advise", () => runLocalScript("fops_cto_diagnose.py", [], output)),
    vscode.commands.registerCommand("fractalops.audit", () => runLocalScript("fops_workspace_audit.py", [], output)),
    vscode.commands.registerCommand("fractalops.scorecard", () => runLocalScript("fops_efficiency_metrics.py", ["--days", "14"], output))
  );
}

export function deactivate(): void {}
