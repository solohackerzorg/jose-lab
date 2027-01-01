// JOSE Lab VS Code extension. Analysis is local, no network calls.
const vscode = require("vscode");
let corePromise = null;
function core() {
  if (!corePromise) corePromise = import("./core.mjs");
  return corePromise;
}
async function showReport(text) {
  const { analyze, reportText } = await core();
  const result = analyze(text.trim());
  const report = reportText(result);
  const decoded = JSON.stringify({ header: result.header, payload: result.payload, sizes: result.sizes, keys: result.keys }, null, 2);
  // Token-controlled text must not break out of the markdown code fence.
  const longestRun = Math.max(0, ...((report + decoded).match(/`+/g) || []).map(r => r.length));
  const fence = "`".repeat(Math.max(3, longestRun + 1));
  const doc = await vscode.workspace.openTextDocument({
    language: "markdown",
    content: "# JOSE Lab report\n\n" + fence + "\n" + report + "\n" + fence + "\n\nDecoded:\n\n" + fence + "json\n" + decoded + "\n" + fence + "\n"
  });
  await vscode.window.showTextDocument(doc, { preview: true });
  const bad = result.findings.filter(f => f.level === "critical" || f.level === "high").length;
  if (bad) vscode.window.showWarningMessage(`JOSE Lab: ${bad} serious finding(s) in this token.`);
  else vscode.window.showInformationMessage("JOSE Lab: no serious structural findings.");
}
function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand("joseLab.analyzeSelection", async () => {
      const editor = vscode.window.activeTextEditor;
      const text = editor ? editor.document.getText(editor.selection) : "";
      if (!text.trim()) { vscode.window.showErrorMessage("Select a JWT, JWE or JWK first."); return; }
      await showReport(text);
    }),
    vscode.commands.registerCommand("joseLab.analyzeClipboard", async () => {
      const text = await vscode.env.clipboard.readText();
      if (!text.trim()) { vscode.window.showErrorMessage("Clipboard is empty."); return; }
      await showReport(text);
    }),
    vscode.commands.registerCommand("joseLab.openPlayground", () =>
      vscode.env.openExternal(vscode.Uri.parse("https://solohackerzorg.github.io/jose-lab/")))
  );
}
function deactivate() {}
module.exports = { activate, deactivate };
