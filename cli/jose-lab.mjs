#!/usr/bin/env node
// JOSE Lab CLI: audit JWT/JWE/JWK locally, CI friendly exit codes.
import { readFileSync } from "node:fs";
import { analyze, checkClaimPolicy, reportText, ATTACK_LIBRARY } from "../docs/core.js";
const args = process.argv.slice(2);
function usage(){console.log(`JOSE Lab CLI
Usage:
  jose-lab <token|jwk-json> [--json] [--fail-on critical|high|medium|low] [--policy policy.json]
  jose-lab --file token.txt [--json]
  jose-lab --attacks
Exit code 1 when a finding at or above --fail-on (default high) exists.`);}
if(!args.length||args.includes("--help")||args.includes("-h")){usage();process.exit(args.length?0:2);}
if(args.includes("--attacks")){for(const a of ATTACK_LIBRARY)console.log(a.name+"\n  "+a.lesson+"\n  "+a.token+"\n");process.exit(0);}
const json=args.includes("--json");
const failOn=(args[args.indexOf("--fail-on")+1]&&args.includes("--fail-on"))?args[args.indexOf("--fail-on")+1]:"high";
let input;
if(args.includes("--file")) input=readFileSync(args[args.indexOf("--file")+1],"utf8").trim();
else input=args.find(a=>!a.startsWith("--")&&a!==failOn);
if(!input){usage();process.exit(2);}
const result=analyze(input);
if(args.includes("--policy")){
  const policy=JSON.parse(readFileSync(args[args.indexOf("--policy")+1],"utf8"));
  result.findings.push(...checkClaimPolicy(result.payload||{},{...policy,alg:result.header?.alg}));
}
const rank={ok:0,low:1,medium:2,high:3,critical:4};
const worst=Math.max(0,...result.findings.map(x=>rank[x.level]??0));
if(json) console.log(JSON.stringify({kind:result.kind,error:result.error||null,header:result.header||null,payload:result.payload||null,findings:result.findings},null,2));
else console.log(reportText(result));
process.exit(result.error||worst>=(rank[failOn]??3)?1:0);
