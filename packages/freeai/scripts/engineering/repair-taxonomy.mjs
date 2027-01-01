// DFC536, DFC538, DFC540, DFC541: Repair taxonomy, safe body normalizer,
// independent test discovery, and sandbox readiness explainer.
// Never executes untrusted candidate code on the host.
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';

export const REPAIR_CATEGORIES=Object.freeze({
  NO_CHANGE:'ABSTAIN',
  SYNTAX:'LIMITED_REPAIR',
  RESPONSE_FORMAT:'DETERMINISTIC_FIX',
  WRONG_BEHAVIOR:'LIMITED_REPAIR',
  MISSING_EDGE_CASE:'LIMITED_REPAIR',
  SCOPE_REJECTED:'ABSTAIN',
  DEPENDENCY_MISMATCH:'ABSTAIN',
  INSUFFICIENT_CONTEXT:'ABSTAIN',
  UNSUPPORTED_TRANSFORM:'ABSTAIN',
  INFRASTRUCTURE:'FIX_ENVIRONMENT',
  TRANSPORT:'FIX_ENVIRONMENT',
  OUTCOME_UNKNOWN:'INSPECT_DO_NOT_RETRY',
  BUDGET_EXHAUSTED:'STOP_BUDGET'
});

export function classifyRepairFailure(input={}){
  const code=String(input.code||'').toUpperCase();
  const msg=String(input.reason||input.error||'');
  if(code==='NO_CHANGE'||/produced no change|unchanged/i.test(msg))return {category:'NO_CHANGE',action:REPAIR_CATEGORIES.NO_CHANGE};
  if(code==='BUDGET'||/budget exhausted|rate limit|429/i.test(msg))return {category:'BUDGET_EXHAUSTED',action:REPAIR_CATEGORIES.BUDGET_EXHAUSTED};
  if(code==='OUTCOME_UNKNOWN'||/OUTCOME_UNKNOWN|uncertain|interrupted/i.test(msg))return {category:'OUTCOME_UNKNOWN',action:REPAIR_CATEGORIES.OUTCOME_UNKNOWN};
  if(code==='TIMEOUT'||code==='CANCELLED'||/ECONNRESET|socket hang up|network|connection failed|HTTP 5\d\d/i.test(msg))return {category:'TRANSPORT',action:REPAIR_CATEGORIES.TRANSPORT};
  if(code==='INFRASTRUCTURE'||/WSL|Podman|timeout|ETIMEDOUT|ECONNREFUSED|image|RAM|memory/i.test(msg))return {category:'INFRASTRUCTURE',action:REPAIR_CATEGORIES.INFRASTRUCTURE};
  if(code==='SCOPE_REJECTED'||/outside the|escape|symlink|scope/i.test(msg))return {category:'SCOPE_REJECTED',action:REPAIR_CATEGORIES.SCOPE_REJECTED};
  if(/missing context|insufficient context/i.test(msg))return {category:'INSUFFICIENT_CONTEXT',action:REPAIR_CATEGORIES.INSUFFICIENT_CONTEXT};
  if(code==='RESPONSE_FORMAT'||/Expected a function body|JSON|fenced|Malformed|single edit/i.test(msg))return {category:'RESPONSE_FORMAT',action:REPAIR_CATEGORIES.RESPONSE_FORMAT};
  if(code==='SYNTAX'||input.syntaxStatus==='FAIL'||/SyntaxError/i.test(msg))return {category:'SYNTAX',action:REPAIR_CATEGORIES.SYNTAX};
  if(/import|dependency|module not found/i.test(msg))return {category:'DEPENDENCY_MISMATCH',action:REPAIR_CATEGORIES.DEPENDENCY_MISMATCH};
  if(/outside the supported|multi-file|ambiguous|unsupported/i.test(msg))return {category:'UNSUPPORTED_TRANSFORM',action:REPAIR_CATEGORIES.UNSUPPORTED_TRANSFORM};
  if(/UNEXPECTED_ERROR|EXPECTED_ERROR_NOT_THROWN|WRONG_ERROR_TYPE/i.test(msg))return {category:'MISSING_EDGE_CASE',action:REPAIR_CATEGORIES.MISSING_EDGE_CASE};
  return {category:'WRONG_BEHAVIOR',action:REPAIR_CATEGORIES.WRONG_BEHAVIOR};
}

export const EVIDENCE_FAILURE_CATEGORIES=Object.freeze([
  'MISSING_CONTEXT',
  'INCORRECT_TASK_INTERPRETATION',
  'INVALID_RESPONSE_FORMAT',
  'INCORRECT_EDIT_TRANSFORMATION',
  'SYNTAX_FAILURE',
  'DEPENDENCY_OR_RUNTIME_FAILURE',
  'INCORRECT_CANDIDATE_BEHAVIOR',
  'VERIFICATION_INFRASTRUCTURE_FAILURE',
  'INSUFFICIENT_EVIDENCE'
]);

const providerFailures={
  BUDGET:'LOCAL_BUDGET',RATE_LIMIT:'UPSTREAM_RATE_LIMIT',AUTH_FAILED:'AUTHENTICATION',
  TIMEOUT:'TRANSPORT_TIMEOUT',CANCELLED:'TRANSPORT_ERROR',UPSTREAM:'TRANSPORT_ERROR',
  UNAVAILABLE:'ELIGIBILITY',MODEL_UNAVAILABLE:'ELIGIBILITY',NO_ELIGIBLE_MODEL:'ELIGIBILITY',
  POLICY:'POLICY_REJECTION',PROVIDER_RESPONSE_FORMAT:'PROVIDER_RESPONSE_FORMAT',
  EMPTY_COMPLETION:'EMPTY_COMPLETION',OUTPUT_TRUNCATED:'OUTPUT_TRUNCATED'
};
export const providerFailureCategory=code=>typeof code==='string'&&Object.hasOwn(providerFailures,code)?providerFailures[code]:null;

export function classifyEvidenceFailure({
  error=null,
  errorCode=null,
  stage=null,
  syntax=null,
  verification=null,
  baselineVerification=null,
  noOp=false,
  contextMeta=null,
  visibleFailures=[]
}={}){
  const msg=String(error||'');
  const code=String(errorCode||'').toUpperCase();
  const observedFacts={
    errorCode:code||null,
    noOp:Boolean(noOp),
    syntaxStatus:syntax?.status??null,
    baselinePassed:baselineVerification?.passed??null,
    baselineTests:baselineVerification?.tests??null,
    candidatePassed:verification?.passed??null,
    candidateTests:verification?.tests??null,
    missingSymbols:contextMeta?.missingSymbols??[],
    visibleFailureReasons:(Array.isArray(visibleFailures)?visibleFailures:[]).map(f=>f.reason).filter(Boolean)
  };
  const out=(category,explanation)=>({
    schema:'dfc-evidence-failure-v1',
    category,
    observedFacts,
    inferredExplanation:{inferred:true,summary:explanation,note:'Heuristic inference from execution evidence; does not assert internal model reasoning.'}
  });
  if((stage==='generate'||stage==='repair')&&providerFailureCategory(code)){
    return out(providerFailureCategory(code),'Provider execution did not produce an accepted candidate response.');
  }
  if(code==='TIMEOUT'||code==='INFRASTRUCTURE' ||/WSL|Podman|image|verification backend/i.test(msg)){
    return out('VERIFICATION_INFRASTRUCTURE_FAILURE','Verification environment or container runner failed before completing behavioral assertions.');
  }
  if(baselineVerification&&baselineVerification.tests>0&&baselineVerification.passed===0&&observedFacts.visibleFailureReasons.length>0&&observedFacts.visibleFailureReasons.every(r=>r==='RUNNER_NONZERO_EXIT'||r==='RUNNER_ERROR')){
    return out('VERIFICATION_INFRASTRUCTURE_FAILURE','Baseline harness exited non-zero on every case, indicating harness/entry/driver mismatch rather than candidate behavior.');
  }
  if(syntax?.status==='FAIL'||/SyntaxError/i.test(msg)){
    return out('SYNTAX_FAILURE','Candidate module failed Node syntax validation.');
  }
  if(/Expected a function body|JSON|fenced|Malformed|single edit|Unexpected token/i.test(msg)){
    return out('INVALID_RESPONSE_FORMAT','Model output did not conform to the required function-body or single-edit JSON envelope.');
  }
  if(/anchor|find|transform|compiled|no change/i.test(msg)||noOp){
    return out('INCORRECT_EDIT_TRANSFORMATION','Edit anchor or deterministic/AST transformation failed or produced no byte change.');
  }
  if(observedFacts.visibleFailureReasons.some(r=>r==='RUNNER_NONZERO_EXIT'||r==='RUNNER_ERROR')||/ERR_MODULE_NOT_FOUND|Cannot find module|ReferenceError/i.test(msg)){
    return out('DEPENDENCY_OR_RUNTIME_FAILURE','Candidate failed at module load or runtime (missing import, symbol, or uncaught runtime error).');
  }
  if((contextMeta?.missingSymbols?.length??0)>0){
    return out('MISSING_CONTEXT','Target function referenced undeclared symbols missing from minimal context.');
  }
  if(verification&&verification.status==='HOST_ASSERTED_FAIL'){
    if(verification.passed===0&&baselineVerification&&baselineVerification.passed>0){
      return out('INCORRECT_TASK_INTERPRETATION','Candidate regressed previously passing control cases while failing target behavior.');
    }
    return out('INCORRECT_CANDIDATE_BEHAVIOR','Candidate loaded and executed but failed independent behavioral assertions.');
  }
  return out('INSUFFICIENT_EVIDENCE','Insufficient execution or diagnostic evidence to assign a specific defect cause.');
}

// Safe format normalizer for legitimate model responses (no task-specific hardcoding).
// Handles fenced JS blocks, JSON {"body":...}, optional matching header, trailing semicolon,
// and strictly extracts a single balanced { ... } body block. Rejects ambiguous output.
export function normalizeFunctionBodyText(raw,fnName){
  if(typeof raw!=='string'||raw.length>24000)return null;
  const trimmed=raw.trim();
  const fence=trimmed.match(/\x60{3}(?:js|mjs|javascript)?\s*\r?\n([\s\S]*?)\r?\n\x60{3}/i);
  let text=fence?fence[1].trim():trimmed;
  if(text.startsWith('{')&&text.includes('"body"')){
    try{
      const parsed=JSON.parse(text);
      if(typeof parsed?.body==='string')text=parsed.body.trim();
    }catch{/* Fall through to brace extraction. */}
  }
  text=text.replace(/;\s*$/,'').trim();
  const headerRe=new RegExp('^(?:export\\s+(?:default\\s+)?)?(?:async\\s+)?function\\s+'+fnName+'\\s*\\([^)]*\\)\\s*(\\{[\\s\\S]*\\})$');
  const headerMatch=text.match(headerRe);
  if(headerMatch)text=headerMatch[1].trim();
  if(!text.startsWith('{')){
    const firstBrace=text.indexOf('{');
    const lastBrace=text.lastIndexOf('}');
    if(firstBrace>=0&&lastBrace>firstBrace){
      const prefix=text.slice(0,firstBrace).trim();
      const suffix=text.slice(lastBrace+1).trim();
      // Reject unexpected code outside the block; allow only brief prose or matching fn header.
      if(suffix.replace(/;/g,'').trim())return null;
      if(prefix&&prefix.length>120)return null;
      text=text.slice(firstBrace,lastBrace+1).trim();
    }
  }
  return text.startsWith('{')&&text.endsWith('}')?text:null;
}

// DFC540: Discover independent test files adjacent to targetPath without guessing silently.
export function discoverIndependentTests(root,targetPath){
  if(typeof targetPath!=='string'||!targetPath||targetPath.includes('..'))return {matches:[],ambiguous:false};
  const dir=path.posix.dirname(targetPath);
  const stem=path.posix.basename(targetPath).replace(/\.(?:mjs|cjs|js)$/,'');
  const absDir=path.join(root,...dir.split('/'));
  if(!fs.existsSync(absDir))return {matches:[],ambiguous:false};
  const candidates=[];
  for(const entry of fs.readdirSync(absDir,{withFileTypes:true})){
    if(!entry.isFile())continue;
    if(/\.(?:test|spec)\.(?:mjs|cjs|js)$/.test(entry.name)&&entry.name.toLowerCase().includes(stem.toLowerCase())){
      candidates.push(path.posix.join(dir,entry.name));
    }
  }
  return {
    matches:candidates.sort(),
    ambiguous:candidates.length>1,
    note:candidates.length===0?'No matching independent test file found.':candidates.length>1?'Multiple matching test files found; choose explicitly.':'Single matching independent test contract discovered.'
  };
}

// DFC541: Guided sandbox readiness explainer (read-only).
export function checkSandboxReadiness(){
  if(process.platform!=='win32'){
    return {ready:false,platform:process.platform,reason:'WSL2 rootless Podman backend currently targets Windows hosts.'};
  }
  const r=spawnSync('wsl.exe',['-d','Ubuntu','--exec','podman','info','--format','{{.Host.Security.Rootless}}'],{
    encoding:'utf8',timeout:8000,windowsHide:true
  });
  const rootless=r.status===0&&r.stdout.trim()==='true';
  return {
    ready:rootless,
    platform:'win32',
    rootlessPodman:rootless,
    ordinaryChatWorks:true,
    hostFallbackAllowed:false,
    guidance:rootless
      ?'WSL2 rootless Podman is ready for isolated verification.'
      :'Optional verified coding requires WSL2 (Ubuntu) with rootless Podman installed. Ordinary chat and Factory drafts remain available without it.'
  };
}
