#!/usr/bin/env node
// JOSE Lab CLI: audit JWT/JWE/JWK locally, CI friendly exit codes.
import { readFileSync } from "node:fs";
import { analyze, checkClaimPolicy, reportText, scoreFindings, ATTACK_LIBRARY } from "../docs/core.js";
const args = process.argv.slice(2);
function usage() {
  console.log(`JOSE Lab CLI
Usage:
  jose-lab <token|jwk-json> [--json] [--fail-on critical|high|medium|low] [--policy policy.json]
  jose-lab --file token.txt [--json]
  jose-lab --file -            read the token from stdin (a leading "Bearer " is accepted)
  jose-lab -                   read the token from stdin
  jose-lab --attacks
Exit code 1 when a finding at or above --fail-on (default high) exists, 2 on usage errors.`);
}
function fail(message) { console.error("jose-lab: " + message); usage(); process.exit(2); }
if (!args.length || args.includes("--help") || args.includes("-h")) { usage(); process.exit(args.length ? 0 : 2); }
if (args.includes("--attacks")) {
  if (args.length !== 1) fail("--attacks takes no other arguments");
  for (const a of ATTACK_LIBRARY) console.log(a.name + "\n  " + a.lesson + "\n  " + a.token + "\n");
  process.exit(0);
}
let json = false, failOn = "high", file = null, policyFile = null, input = null;
for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === "--json") json = true;
  else if (arg === "--fail-on" || arg === "--file" || arg === "--policy") {
    const value = args[++i];
    if (value === undefined) fail(arg + " needs a value");
    if (arg === "--fail-on") failOn = value;
    else if (arg === "--file") file = value;
    else policyFile = value;
  } else if (arg.startsWith("--")) fail("unknown option " + JSON.stringify(arg));
  else if (input === null) input = arg;
  else fail("unexpected extra argument: " + JSON.stringify(arg));
}
if (!["critical", "high", "medium", "low"].includes(failOn))
  fail("--fail-on must be critical, high, medium or low, got " + JSON.stringify(failOn));
function readInputFile(path, label) {
  try { return readFileSync(path === "-" ? 0 : path, "utf8"); }
  catch (e) { fail("cannot read " + label + " file " + JSON.stringify(path) + ": " + e.message); }
}
if (file && input !== null) fail("give the token either as an argument or with --file, not both");
if (file) input = readInputFile(file, "token").trim();
else if (input === "-") input = readInputFile("-", "token").trim();
if (!input) fail("no token given");
const result = analyze(input);
if (policyFile) {
  let policy;
  try { policy = JSON.parse(readInputFile(policyFile, "policy")); }
  catch (e) { fail("policy file is not valid JSON: " + e.message); }
  if (!policy || typeof policy !== "object" || Array.isArray(policy))
    fail("policy file must contain a JSON object");
  result.findings.push(...checkClaimPolicy(result.payload || {}, { ...policy, alg: result.header?.alg }));
  Object.assign(result, scoreFindings(result.findings));
}
const rank = { ok: 0, low: 1, medium: 2, high: 3, critical: 4 };
const worst = Math.max(0, ...result.findings.map(x => rank[x.level] ?? 0));
if (json) console.log(JSON.stringify({ kind: result.kind, error: result.error || null, score: result.score ?? null, grade: result.grade ?? null, header: result.header || null, payload: result.payload || null, findings: result.findings }, null, 2));
else console.log(reportText(result));
process.exit(result.error || worst >= rank[failOn] ? 1 : 0);
