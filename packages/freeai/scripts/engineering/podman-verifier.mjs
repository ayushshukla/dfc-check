import {evidenceFromReceipt,saveObservation,saveIsolatedObservation} from './verification-observation.mjs';
import {isDeepStrictEqual} from 'node:util';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

import {
    createHash,randomUUID
} from 'node:crypto';

import {spawnSync} from 'node:child_process';

export const sha256=value=>createHash('sha256')
    .update(value).digest('hex');

const image='docker.io/library/node:24-alpine';

const check=(condition,message)=>{
    if(!condition)throw Error(message);
};

function safePath(value){

    check(
        typeof value==='string'&&
        value.length<=240&&
        value.split('/').every(part=>
            /^[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(part)
        )&&
        /\.(mjs|cjs|js|json)$/.test(value),
        'Unsupported snapshot path'
    );

    return value;
}

function linux(args,allowed=[0],timeout=75000){

    const result=spawnSync(
        'wsl.exe',
        ['-d','Ubuntu','--exec',...args],
        {
            encoding:'utf8',
            timeout,
            maxBuffer:4*1024*1024,
            windowsHide:true
        }
    );

    check(
        !result.error&&
        allowed.includes(result.status),
        result.error?.message||
        result.stderr||
        result.stdout||
        'Linux execution failed'
    );

    return result;
}

const output=args=>linux(args).stdout.trim();

function boundedLinux(remainingMs,args,allowed=[0],limit=75000){
    const room=Math.floor(remainingMs());
    check(room>0,'Verification deadline exceeded');
    return linux(args,allowed,Math.min(limit,room));
}

export function inspectPodmanImageId(remainingMs=()=>Infinity){
    check(process.platform==='win32','WSL verification backend requires Windows');
    const output=args=>boundedLinux(remainingMs,args).stdout.trim();
    const rootless=output(['podman','info','--format','{{.Host.Security.Rootless}}']);
    check(rootless==='true','Rootless Podman required');
    const imageId=output(['podman','image','inspect','--format','{{.Id}}',image]);
    check(/^(?:sha256:)?[a-f0-9]{64}$/.test(imageId),'Invalid execution image identity');
    return imageId;
}

export function collectVerificationSnapshot(directory){

    const root=fs.realpathSync(directory);

    const files=[];

    let bytes=0;

    function walk(folder,prefix=''){

        for(const entry of fs.readdirSync(
            folder,{withFileTypes:true}
        )){

            const absolute=path.join(folder,entry.name);

            const relative=prefix
                ?prefix+'/'+entry.name
                :entry.name;

            const stat=fs.lstatSync(absolute);

            check(
                !stat.isSymbolicLink(),
                'Symbolic links prohibited in snapshot'
            );

            if(stat.isDirectory()){

                walk(absolute,relative);
                continue;
            }

            check(
                stat.isFile()&&stat.nlink===1,
                'Unsupported or hard-linked snapshot file'
            );

            safePath(relative);

            bytes+=stat.size;

            check(
                bytes<=2*1024*1024&&files.length<60,
                'Snapshot exceeds verification limits'
            );

            files.push({
                path:relative,
                content:fs.readFileSync(absolute)
            });
        }
    }

    walk(root);

    return files.sort(
        (a,b)=>a.path.localeCompare(b.path)
    );
}

export function verifyPodmanSnapshot({
    files,
    targetPath,
    testPath,
    baselineContent,
    baselineSHA256,
    expectedCandidateSHA256,
    expectedTestSHA256,
    expectedTests,
    observationStore,
    expectedImageId
}){

    check(
        process.platform==='win32',
        'WSL verification backend requires Windows'
    );

    safePath(targetPath);
    safePath(testPath);

    check(
        targetPath!==testPath&&
        Array.isArray(files)&&
        files.length>=2&&files.length<=60&&
        Number.isSafeInteger(expectedTests)&&
        expectedTests>0&&expectedTests<=1000,
        'Invalid verification request'
    );

    for(const digest of [
        baselineSHA256,
        expectedCandidateSHA256,
        expectedTestSHA256
    ]){
        check(
            typeof digest==='string'&&
            /^[a-f0-9]{64}$/.test(digest),
            'Invalid verification fingerprint'
        );
    }

    check(
        Buffer.isBuffer(baselineContent)&&
        baselineContent.length<=2*1024*1024&&
        sha256(baselineContent)===baselineSHA256,
        'Baseline fingerprint mismatch'
    );

    const staged=new Map();

    let totalBytes=0;

    for(const file of files){

        const name=safePath(file.path);

        check(
            !staged.has(name)&&
            Buffer.isBuffer(file.content),
            'Invalid or duplicate snapshot entry'
        );

        totalBytes+=file.content.length;

        check(
            totalBytes<=2*1024*1024,
            'Snapshot exceeds byte limit'
        );

        staged.set(name,Buffer.from(file.content));
    }

    check(
        staged.has(targetPath)&&
        staged.has(testPath),
        'Required candidate or tests missing'
    );

    check(
        sha256(staged.get(targetPath))===
            expectedCandidateSHA256,
        'Candidate fingerprint mismatch'
    );

    check(
        sha256(staged.get(testPath))===
            expectedTestSHA256,
        'Test fingerprint mismatch'
    );

    const manifest=[...staged.entries()]
        .map(([name,content])=>({
            path:name,
            sha256:sha256(content),
            bytes:content.length
        }))
        .sort((a,b)=>a.path.localeCompare(b.path));

    const snapshotSHA256=sha256(
        JSON.stringify(manifest)
    );

    const rootless=output([
        'podman','info','--format',
        '{{.Host.Security.Rootless}}'
    ]);

    check(rootless==='true','Rootless Podman required');

    const imageId=output([
        'podman','image','inspect',
        '--format','{{.Id}}',image
    ]);

    check(
        /^(?:sha256:)?[a-f0-9]{64}$/.test(imageId),
        'Invalid execution image identity'
    );

    if(observationStore!==undefined){
        check(typeof observationStore?.createSecretOnce==='function'&&typeof expectedImageId==='string',
            'Persistent verification requires an atomic store and pinned image');
    }
    if(expectedImageId!==undefined){
        check(typeof expectedImageId==='string'&&/^(?:sha256:)?[a-f0-9]{64}$/.test(expectedImageId)&&
            expectedImageId.replace(/^sha256:/,'')===imageId.replace(/^sha256:/,''),
            'Approved verification image changed');
    }

    const temporary=fs.mkdtempSync(
        path.join(os.tmpdir(),'dfc-verify-')
    );

    const name='dfc-'+randomUUID();

    let linuxTemp=null;

    const started=Date.now();

    try{

        for(const [relative,content] of staged){

            const destination=path.join(
                temporary,...relative.split('/')
            );

            fs.mkdirSync(
                path.dirname(destination),
                {recursive:true}
            );

            fs.writeFileSync(destination,content);
        }

        const translated=output([
            'wslpath','-a',temporary
        ]);

        const created=output([
            'mktemp','-d','/tmp/dfc-verify.XXXXXXXX'
        ]);

        check(
            /^\/tmp\/dfc-verify\.[A-Za-z0-9]{8}$/.test(created),
            'Invalid isolated workspace'
        );

        linuxTemp=created;

        linux([
            'cp','-r','--',
            translated+'/.',linuxTemp+'/'
        ]);

        // Verify that every staged file arrived unchanged.
        const copied=output([
            'sha256sum','--',
            ...manifest.map(
                item=>linuxTemp+'/'+item.path
            )
        ]).split(/\r?\n/);

        check(
            copied.length===manifest.length&&
            copied.every((line,index)=>
                line.split(/\s+/)[0]===manifest[index].sha256
            ),
            'Snapshot transport integrity failed'
        );

        const run=linux([
            'timeout','--kill-after=5s','60s',
            'podman','run','--rm',
            '--name',name,
            '--pull=never',
            '--network','none',
            '--read-only',
            '--cap-drop','ALL',
            '--security-opt','no-new-privileges',
            '--http-proxy=false',
            '--userns=keep-id',
            '--memory','512m',
            '--cpus','1',
            '--pids-limit','64',
            '--tmpfs',
            '/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777',
            '--env','HOME=/tmp',
            '--env','LOCALAPPDATA=/tmp',
            '--mount',
            `type=bind,source=${linuxTemp},target=/case,readonly`,
            '--workdir','/case',
            imageId,
            'node','--test','--test-reporter=tap',
            testPath
        ],[0,1],75000);

        function count(label){

            const matches=[
                ...run.stdout.matchAll(
                    new RegExp(
                        '^# '+label+' (\\d+)\\s*$','gm'
                    )
                )
            ];

            check(
                matches.length===1,
                'Missing or ambiguous test summary: '+label
            );

            return Number(matches[0][1]);
        }

        const passed=count('pass');
        const failed=count('fail');
        const tests=count('tests');

        check(
            tests===expectedTests&&
            passed+failed===expectedTests&&
            count('cancelled')===0&&
            count('skipped')===0&&
            count('todo')===0,
            'Incomplete behavioral verification'
        );

        check(
            (run.status===0&&failed===0)||
            (run.status===1&&failed>0),
            'Inconsistent verification exit status'
        );

        const receipt={
            schema:'dfc-behavioral-verification-v1',
            status:failed===0
                ?'BEHAVIORAL_PASS'
                :'BEHAVIORAL_FAIL',
            engine:'WSL2_ROOTLESS_PODMAN',
            imageId,
            baselineSHA256,
            candidateSHA256:expectedCandidateSHA256,
            testSHA256:expectedTestSHA256,
            snapshotSHA256,
            targetPath,
            testPath,
            tests,
            passed,
            failed,
            exitCode:run.status,
            elapsedMs:Date.now()-started,
            logSHA256:sha256(run.stdout),
            completedAt:new Date().toISOString()
        };

        const receiptDigest=sha256(JSON.stringify(receipt));
        return {
            receipt,
            receiptDigest,
            observation:observationStore===undefined
                ?evidenceFromReceipt(receipt,receiptDigest,run.stdout)
                :saveObservation(observationStore,{receipt,receiptDigest,log:run.stdout}),
            log:run.stdout,
            stderr:run.stderr,
            failingTests:run.stdout.split(/\r?\n/)
                .filter(line=>/^not ok /.test(line))
        };

    }finally{

        try{
            linux([
                'podman','rm','-f','--ignore',name
            ]);
        }catch(error){
            console.error(
                'Container cleanup warning:',error.message
            );
        }

        if(linuxTemp){
            try{
                linux(['rm','-rf','--',linuxTemp]);
            }catch(error){
                console.error(
                    'Snapshot cleanup warning:',error.message
                );
            }
        }

        fs.rmSync(
            temporary,{recursive:true,force:true}
        );
    }
}

// Round 1 (v2): Host-asserted isolated case verification.
// Candidate NEVER receives expected outputs or test assertions.
// All assertions & aggregation execute on the host outside the container.
// A forged TAP line, early process.exit(0), timeout or malformed JSON cannot pass.
const CASE_RUNNER_SOURCE=[
  'import {pathToFileURL} from "node:url";',
  'import path from "node:path";',
  'const payload=JSON.parse(await new Promise((res,rej)=>{let d="";process.stdin.setEncoding("utf8");process.stdin.on("data",c=>{d+=c;if(d.length>65536)rej(Error("input limit"));});process.stdin.on("end",()=>res(d));process.stdin.on("error",rej);}));',
  'const mod=await import(pathToFileURL(path.resolve("/case",payload.targetPath)).href);',
  'const fn=mod[payload.exportName];',
  'if(typeof fn!=="function"){process.stdout.write("\\n"+payload.marker+JSON.stringify({ok:false,errorName:"TypeError",errorMessage:"Export is not a function"})+"\\n");process.exit(0);}',
  'try{const value=await fn(...payload.args);process.stdout.write("\\n"+payload.marker+JSON.stringify({ok:true,value})+"\\n");}',
  'catch(err){process.stdout.write("\\n"+payload.marker+JSON.stringify({ok:false,errorName:err?.name||"Error",errorMessage:String(err?.message||"").slice(0,200)})+"\\n");}'
].join('\n');

function validateCases(cases){
  check(Array.isArray(cases)&&cases.length>0&&cases.length<=200,'Provide 1-200 host-owned verification cases.');
  const ids=new Set();
  for(const c of cases){
    check(c&&typeof c==='object'&&typeof c.id==='string'&&/^[A-Za-z0-9_.:-]{1,64}$/.test(c.id)&&!ids.has(c.id),'Invalid or duplicate case id.');
    ids.add(c.id);
    check(typeof c.exportName==='string'&&/^[A-Za-z_$][\w$]*$/.test(c.exportName),'Invalid case exportName.');
    check(Array.isArray(c.args)&&JSON.stringify(c.args).length<=16384,'Invalid case args.');
    const hasExpected=Object.hasOwn(c,'expected'),hasErr=Object.hasOwn(c,'expectedError');
    check(hasExpected!==hasErr,'Each case must specify exactly one of expected or expectedError.');
    if(hasErr){
      check(typeof c.expectedError==='string'&&c.expectedError.length>0&&c.expectedError.length<=80,'Invalid expectedError.');
    }
  }
}

export function hashCasesSpec(cases){
  validateCases(cases);
  return sha256(JSON.stringify(cases));
}

function parseMarkedFrame(stdout,marker){
  if(typeof stdout!=='string')return null;
  const lines=stdout.split(/\r?\n/).filter(l=>l.startsWith(marker));
  if(lines.length!==1)return null;
  const raw=lines[0].slice(marker.length);
  if(raw.length>65536)return null;
  try{
    const obj=JSON.parse(raw);
    if(!obj||typeof obj!=='object'||typeof obj.ok!=='boolean')return null;
    return obj;
  }catch{
    return null;
  }
}

function evaluateCaseOutput(spec,parsed){
  if(!parsed)return {passed:false,reason:'MALFORMED_OR_MISSING_FRAME'};
  const safeErrName=typeof parsed.errorName==='string'&&/^[A-Za-z_$][\w$]{0,40}$/.test(parsed.errorName)?parsed.errorName:'Error';
  if(Object.hasOwn(spec,'expectedError')){
    if(parsed.ok)return {passed:false,reason:'EXPECTED_ERROR_NOT_THROWN'};
    if(parsed.errorName!==spec.expectedError)return {passed:false,reason:'WRONG_ERROR_TYPE:'+safeErrName};
    return {passed:true,reason:null};
  }
  if(!parsed.ok)return {passed:false,reason:'UNEXPECTED_ERROR:'+safeErrName};
  return isDeepStrictEqual(parsed.value,spec.expected)
    ?{passed:true,reason:null}
    :{passed:false,reason:'VALUE_MISMATCH'};
}

function defaultPodmanCaseInvoke({linuxTemp,imageId,targetPath,exportName,args,marker,timeoutMs=15000,remainingMs=()=>Infinity}){
  const name='dfc-case-'+randomUUID();
  const payload=JSON.stringify({targetPath,exportName,args,marker});
  try{
    const res=spawnSync('wsl.exe',[
      '-d','Ubuntu','--exec',
      'timeout','--kill-after=3s',Math.max(1,Math.ceil(timeoutMs/1000))+'s',
      'podman','run','--rm','-i',
      '--name',name,
      '--pull=never',
      '--network','none',
      '--read-only',
      '--cap-drop','ALL',
      '--security-opt','no-new-privileges',
      '--http-proxy=false',
      '--userns=keep-id',
      '--memory','256m',
      '--cpus','1',
      '--pids-limit','32',
      '--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777',
      '--env','HOME=/tmp',
      '--mount',`type=bind,source=${linuxTemp},target=/case,readonly`,
      '--workdir','/case',
      imageId,'node','/case/__dfc_runner.mjs'
    ],{
      input:payload,
      encoding:'utf8',
      timeout:Math.max(1,Math.min(timeoutMs+5000,Math.floor(remainingMs()))),
      maxBuffer:1024*1024,
      windowsHide:true
    });
    return {
      stdout:res.stdout||'',
      stderr:res.stderr||'',
      status:res.status,
      error:res.error?.message||null,
      timedOut:res.error?.code==='ETIMEDOUT'||res.status===124
    };
  }finally{
    try{
      // A bounded cleanup allowance keeps container removal independent of
      // the candidate's execution allowance.
      boundedLinux(()=>Math.max(1000,Math.min(2000,remainingMs())),['podman','rm','-f','--ignore',name]);
    }catch{}
  }
}

export function verifyPodmanCases({
  files,
  targetPath,
  cases,
  baselineContent,
  baselineSHA256,
  expectedCandidateSHA256,
  expectedCasesSHA256,
  expectedImageId,
  observationStore,
  caseInvoker=null,
  visibleCaseIds=[],
  remainingMs=()=>Infinity
}){
  safePath(targetPath);
  validateCases(cases);
  check(Array.isArray(visibleCaseIds)&&visibleCaseIds.length<=12&&
    visibleCaseIds.every(id=>cases.some(spec=>spec.id===id)),'Invalid visible case IDs.');
  const visible=new Set(visibleCaseIds);
  const casesSHA256=hashCasesSpec(cases);
  check(Array.isArray(files)&&files.length>=1&&files.length<=59,'Invalid verification snapshot files.');
  for(const d of [baselineSHA256,expectedCandidateSHA256,expectedCasesSHA256]){
    check(typeof d==='string'&&/^[a-f0-9]{64}$/.test(d),'Invalid verification fingerprint.');
  }
  check(casesSHA256===expectedCasesSHA256,'Cases specification fingerprint mismatch.');
  check(Buffer.isBuffer(baselineContent)&&sha256(baselineContent)===baselineSHA256,'Baseline fingerprint mismatch.');

  const staged=new Map();
  let totalBytes=0;
  for(const file of files){
    const name=safePath(file.path);
    check(name!=='__dfc_runner.mjs'&&!staged.has(name)&&Buffer.isBuffer(file.content),'Invalid or duplicate snapshot entry.');
    totalBytes+=file.content.length;
    check(totalBytes<=2*1024*1024,'Snapshot exceeds byte limit.');
    staged.set(name,Buffer.from(file.content));
  }
  check(staged.has(targetPath),'Candidate target file missing from snapshot.');
  check(sha256(staged.get(targetPath))===expectedCandidateSHA256,'Candidate fingerprint mismatch.');

  const manifest=[...staged.entries()]
    .map(([name,content])=>({path:name,sha256:sha256(content),bytes:content.length}))
    .sort((a,b)=>a.path.localeCompare(b.path));
  const snapshotSHA256=sha256(JSON.stringify(manifest));

  const usingRealPodman=caseInvoker===null;
  const linux=(args,allowed)=>boundedLinux(remainingMs,args,allowed);
  const output=args=>linux(args).stdout.trim();
  let imageId=expectedImageId;
  if(usingRealPodman){
    check(process.platform==='win32','WSL verification backend requires Windows.');
    const rootless=output(['podman','info','--format','{{.Host.Security.Rootless}}']);
    check(rootless==='true','Rootless Podman required.');
    imageId=output(['podman','image','inspect','--format','{{.Id}}',image]);
    check(/^(?:sha256:)?[a-f0-9]{64}$/.test(imageId),'Invalid execution image identity.');
    if(expectedImageId!==undefined){
      check(typeof expectedImageId==='string'&&
        expectedImageId.replace(/^sha256:/,'')===imageId.replace(/^sha256:/,''),
        'Approved verification image changed.');
    }
  }else{
    check(typeof imageId==='string'&&/^(?:sha256:)?[a-f0-9]{64}$/.test(imageId),'Mock case verifier requires explicit imageId.');
  }

  let temporary=null,linuxTemp=null;
  const started=Date.now();
  try{
    if(usingRealPodman){
      temporary=fs.mkdtempSync(path.join(os.tmpdir(),'dfc-v2-'));
      for(const [relative,content] of staged){
        const dest=path.join(temporary,...relative.split('/'));
        fs.mkdirSync(path.dirname(dest),{recursive:true});
        fs.writeFileSync(dest,content);
      }
      fs.writeFileSync(path.join(temporary,'__dfc_runner.mjs'),CASE_RUNNER_SOURCE,'utf8');
      const translated=output(['wslpath','-a',temporary]);
      const created=output(['mktemp','-d','/tmp/dfc-v2.XXXXXXXX']);
      check(/^\/tmp\/dfc-v2\.[A-Za-z0-9]{8}$/.test(created),'Invalid isolated workspace.');
      linuxTemp=created;
      linux(['cp','-r','--',translated+'/.',linuxTemp+'/']);
      const copied=output(['sha256sum','--',...manifest.map(item=>linuxTemp+'/'+item.path)]).split(/\r?\n/);
      check(copied.length===manifest.length&&copied.every((l,i)=>l.split(/\s+/)[0]===manifest[i].sha256),'Snapshot transport integrity failed.');
    }

    const invoke=usingRealPodman?defaultPodmanCaseInvoke:caseInvoker;
    const caseResults=[];
    let passed=0,failed=0,executed=0;
    for(const spec of cases){
      // Unique per-case host marker; candidate never sees expected output.
      const marker='__DFC_FRAME_'+randomUUID()+'__:';
      const room=remainingMs();
      const outcome=room<5000?{timedOut:true}:invoke({
        linuxTemp,imageId,targetPath,exportName:spec.exportName,args:spec.args,marker,
        timeoutMs:Math.min(15000,Math.floor(room)-4500),remainingMs
      });
      if(outcome.timedOut||remainingMs()<=0){
        failed++;
        caseResults.push({id:spec.id,passed:false,reason:'TIMEOUT'});
        continue;
      }
      if(outcome.error){
        failed++;
        caseResults.push({id:spec.id,passed:false,reason:'RUNNER_ERROR'});
        continue;
      }
      if(outcome.status!==0){
        failed++;
        caseResults.push({id:spec.id,passed:false,reason:'RUNNER_NONZERO_EXIT'});
        continue;
      }
      const parsed=parseMarkedFrame(outcome.stdout,marker);
      if(parsed)executed++;
      const evaluated=evaluateCaseOutput(spec,parsed);
      if(evaluated.passed)passed++;else failed++;
      const caseResult={id:spec.id,passed:evaluated.passed,reason:evaluated.reason};
      if(!evaluated.passed&&visible.has(spec.id)&&parsed){
        if(parsed.ok){
          const value=JSON.stringify(parsed.value);
          caseResult.actual=value===undefined?{kind:'UNDEFINED'}:
            value.length<=512?{kind:'VALUE',value:parsed.value}:{kind:'VALUE_TOO_LARGE'};
        }else{
          const name=parsed.errorName;
          caseResult.actual={kind:'ERROR',name:typeof name==='string'&&/^[A-Za-z_$][\w$]{0,40}$/.test(name)?name:'Error'};
        }
      }
      caseResults.push(caseResult);
    }

    const status=executed===cases.length&&failed===0?'HOST_ASSERTED_PASS':'HOST_ASSERTED_FAIL';
    const receipt={
      schema:'dfc-isolated-case-verification-v2',
      engine:'WSL2_ROOTLESS_PODMAN',
      assurance:'HOST_ASSERTED_ISOLATED',
      status,
      imageId,
      baselineSHA256,
      candidateSHA256:expectedCandidateSHA256,
      casesSHA256,
      snapshotSHA256,
      targetPath,
      tests:cases.length,
      executed,
      passed,
      failed,
      elapsedMs:Date.now()-started,
      completedAt:new Date().toISOString()
    };
    const receiptDigest=sha256(JSON.stringify(receipt));
    const observation=observationStore
      ?saveIsolatedObservation(observationStore,{receipt,receiptDigest})
      :Object.freeze({schema:'dfc-verification-observation-v2',receiptDigest,assurance:'HOST_ASSERTED_ISOLATED',receipt:Object.freeze({...receipt}),promotionAuthorized:false,releaseAuthorized:false});
    return {
      receipt,
      receiptDigest,
      observation,
      caseResults,
      failingTests:caseResults.filter(c=>!c.passed).map(c=>`${c.id}: ${c.reason}`)
    };
  }finally{
    if(linuxTemp){try{boundedLinux(()=>2000,['rm','-rf','--',linuxTemp]);}catch{}}
    if(temporary){fs.rmSync(temporary,{recursive:true,force:true});}
  }
}
