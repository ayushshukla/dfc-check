// DFC411-430. Adapted from DevLoop evidence runtime and persistence models.
// A content digest establishes consistency only. Never grant execution or release here.
import {createHash} from 'node:crypto';

const digest=value=>createHash('sha256').update(value).digest('hex');
const isHash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const check=(ok,why)=>{if(!ok)throw Error('Verification evidence: '+why)};
const hashes=['baselineSHA256','candidateSHA256','testSHA256','snapshotSHA256','logSHA256'];
const binding=[...hashes.slice(0,4),'targetPath','testPath','imageId','tests'];
const keys=[...binding,'schema','engine','status','passed','failed','exitCode','elapsedMs','logSHA256','completedAt'];
const safePath=v=>typeof v==='string'&&v.length<=240&&
  v.split('/').every(s=>/^[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(s))&&/\.(mjs|cjs|js|json)$/.test(v);
const count=n=>Number.isSafeInteger(n)&&n>=0;

function validate(r,id){
  check(r&&Object.getPrototypeOf(r)===Object.prototype&&
    Object.keys(r).length===keys.length&&keys.every(k=>Object.hasOwn(r,k)),'unexpected fields');
  check(isHash(id)&&digest(JSON.stringify(r))===id,'receipt digest mismatch');
  check(r.schema==='dfc-behavioral-verification-v1'&&r.engine==='WSL2_ROOTLESS_PODMAN','unsupported engine or schema');
  check(hashes.every(k=>isHash(r[k]))&&typeof r.imageId==='string'&&
    /^(sha256:)?[a-f0-9]{64}$/.test(r.imageId),'invalid fingerprint');
  check(safePath(r.targetPath)&&safePath(r.testPath)&&r.targetPath!==r.testPath,'invalid paths');
  check(count(r.tests)&&r.tests>0&&r.tests<=1000&&count(r.passed)&&count(r.failed)&&
    r.passed+r.failed===r.tests&&count(r.elapsedMs),'invalid totals');
  check(r.status===(r.failed===0?'BEHAVIORAL_PASS':'BEHAVIORAL_FAIL')&&
    r.exitCode===(r.failed===0?0:1),'inconsistent outcome');
  check(typeof r.completedAt==='string'&&Number.isFinite(Date.parse(r.completedAt))&&
    new Date(r.completedAt).toISOString()===r.completedAt,'invalid completion time');
}

export function evidenceFromReceipt(receipt,receiptDigest,log){
  validate(receipt,receiptDigest);
  check(typeof log==='string'&&digest(log)===receipt.logSHA256,'log mismatch');
  return metadata(receipt,receiptDigest);
}

function metadata(receipt,receiptDigest){
  return Object.freeze({
    schema:'dfc-verification-observation-v1',receiptDigest,
    sourceType:'COMMAND_OUTPUT',metadataOnly:true,
    assurance:'CONTAINER_TAP_ADVISORY',legacyReceipt:true,
    observedAt:receipt.completedAt,status:receipt.failed?'FAILED':'PRESENT',
    receipt:Object.freeze({...receipt}),trust:'UNVERIFIED',
    supportsClaim:'Outcome of the recorded test selection only (same-process TAP; not immune to stdout forgery)',
    doesNotProve:'Trusted authorship, forgery-proof TAP, sufficient coverage, approval or release readiness',
    promotionAuthorized:false,releaseAuthorized:false
  });
}

// Optional storage through an injected secret-store interface. No raw logs,
// source, task text, model output or caller-supplied approval fields are saved.
function key(id){
  check(isHash(id),'invalid record identifier');
  return 'dfc-verification-observation-v1-'+id;
}

export function saveObservation(store,{receipt,receiptDigest,log}){
  const record=evidenceFromReceipt(receipt,receiptDigest,log);
  const name=key(receiptDigest);
  const existing=store.readSecret(name);
  if(existing===null||existing===undefined){
    store.createSecretOnce(name,{receipt:record.receipt});
  }
  const saved=store.readSecret(name);
  validate(saved?.receipt,receiptDigest);
  return record;
}

// Supply the expected binding independently, never from an uploaded receipt.
export function inspectObservation(store,id,expected){
  const row=store.readSecret(key(id));
  const flags={promotionAuthorized:false,releaseAuthorized:false,trust:'UNVERIFIED'};
  if(row===null||row===undefined)return {...flags,status:'MISSING'};
  if(row.receipt?.schema==='dfc-isolated-case-verification-v2'){
    return inspectIsolatedObservation(store,id,expected);
  }
  validate(row.receipt,id);
  const changed=binding.filter(k=>!expected||!Object.hasOwn(expected,k)||row.receipt[k]!==expected[k]);
  if(changed.length)return {...flags,status:'STALE',changed};
  return metadata(row.receipt,id);
}

// Round 1 (v2): Host-asserted isolated case verification receipts.
// Never silently upgraded from v1 TAP receipts.
const v2Hashes=['baselineSHA256','candidateSHA256','casesSHA256','snapshotSHA256'];
const v2Binding=[...v2Hashes,'targetPath','imageId','tests'];
const v2Keys=[...v2Binding,'schema','engine','assurance','status','executed','passed','failed','elapsedMs','completedAt'];

function validateV2(r,id){
  check(r&&Object.getPrototypeOf(r)===Object.prototype&&
    Object.keys(r).length===v2Keys.length&&v2Keys.every(k=>Object.hasOwn(r,k)),'unexpected v2 fields');
  check(isHash(id)&&digest(JSON.stringify(r))===id,'v2 receipt digest mismatch');
  check(r.schema==='dfc-isolated-case-verification-v2'&&
    r.engine==='WSL2_ROOTLESS_PODMAN'&&
    r.assurance==='HOST_ASSERTED_ISOLATED','unsupported v2 schema, engine or assurance');
  check(v2Hashes.every(k=>isHash(r[k]))&&typeof r.imageId==='string'&&
    /^(sha256:)?[a-f0-9]{64}$/.test(r.imageId),'invalid v2 fingerprint');
  check(safePath(r.targetPath),'invalid v2 targetPath');
  check(count(r.tests)&&r.tests>0&&r.tests<=200&&
    count(r.executed)&&r.executed<=r.tests&&
    count(r.passed)&&count(r.failed)&&
    r.passed+r.failed===r.tests&&
    count(r.elapsedMs),'invalid v2 totals');
  const expectedStatus=r.executed===r.tests&&r.failed===0?'HOST_ASSERTED_PASS':'HOST_ASSERTED_FAIL';
  check(r.status===expectedStatus,'inconsistent v2 outcome');
  check(typeof r.completedAt==='string'&&Number.isFinite(Date.parse(r.completedAt))&&
    new Date(r.completedAt).toISOString()===r.completedAt,'invalid v2 completion time');
}

function metadataV2(receipt,receiptDigest){
  return Object.freeze({
    schema:'dfc-verification-observation-v2',receiptDigest,
    sourceType:'HOST_ASSERTED_CASES',metadataOnly:true,
    assurance:'HOST_ASSERTED_ISOLATED',legacyReceipt:false,
    observedAt:receipt.completedAt,status:receipt.failed?'FAILED':'PRESENT',
    receipt:Object.freeze({...receipt}),trust:'HOST_ASSERTED_ONLY',
    supportsClaim:'Host-side assertions executed against isolated candidate without exposing expected answers',
    doesNotProve:'Completeness of case specification, trusted authorship, approval or release readiness',
    promotionAuthorized:false,releaseAuthorized:false
  });
}

export function saveIsolatedObservation(store,{receipt,receiptDigest}){
  validateV2(receipt,receiptDigest);
  const record=metadataV2(receipt,receiptDigest);
  const name=key(receiptDigest);
  const existing=store.readSecret(name);
  if(existing===null||existing===undefined){
    store.createSecretOnce(name,{receipt:record.receipt});
  }
  const saved=store.readSecret(name);
  validateV2(saved?.receipt,receiptDigest);
  return record;
}

export function inspectIsolatedObservation(store,id,expected){
  const row=store.readSecret(key(id));
  const flags={promotionAuthorized:false,releaseAuthorized:false,trust:'UNVERIFIED'};
  if(row===null||row===undefined)return {...flags,status:'MISSING'};
  if(row.receipt?.schema!=='dfc-isolated-case-verification-v2'){
    return {...flags,status:'ASSURANCE_MISMATCH',reason:'Legacy v1 TAP receipt cannot satisfy v2 host-asserted requirement.'};
  }
  validateV2(row.receipt,id);
  const changed=v2Binding.filter(k=>!expected||!Object.hasOwn(expected,k)||row.receipt[k]!==expected[k]);
  if(changed.length)return {...flags,status:'STALE',changed};
  return metadataV2(row.receipt,id);
}
