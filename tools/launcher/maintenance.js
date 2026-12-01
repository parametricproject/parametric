import {createHash} from 'node:crypto'
import {execFile} from 'node:child_process'
import {existsSync,lstatSync,mkdirSync,mkdtempSync,readFileSync,realpathSync,rmSync,writeFileSync} from 'node:fs'
import {homedir} from 'node:os'
import {dirname,isAbsolute,join} from 'node:path'
import {promisify} from 'node:util'
import {componentSelection} from './components.js'
import {requireStopped,setupEnvironment} from './setup-runner.js'

const execute = promisify(execFile)
const repository = 'parametricproject/parametric'
const recoveryGuide = 'See docs/user/BETA4_RECOVERY.md in the release source for offline administration.'
const signer='/usr/local/libexec/parametric/recovery-sign.py'
const identitySetup='/usr/local/libexec/parametric/recovery-setup.py'
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/

export function releaseVersion(value){
  const match=/^v?(\d+)\.(\d+)\.(\d+)(?:-(dev|beta)\.(\d+))?$/.exec(value)
  if(!match)return
  const [,major,minor,patch,stage,revision]=match
  return [Number(major),Number(minor),Number(patch),stage==='dev'?0:stage==='beta'?1:2,Number(revision??0)]
}
function newer(a,b){
  return a.some((part,index)=>part>b[index] && a.slice(0,index).every((v,i)=>v===b[i]))
}

function requireProtectedTool(tool){
  for(let path=tool;;path=dirname(path)){
    const item=lstatSync(path,{throwIfNoEntry:false})
    if(!item || item.uid!==0 || item.mode&0o022 || (path===tool?!item.isFile():!item.isDirectory()))
      throw Error('Have the host administrator install the protected recovery tools. See docs/developer/ENGINE_RECOVERY_IDENTITY.md.')
    if(path===dirname(path))return
  }
}
function privateInput(path,limit){
  const st=lstatSync(path)
  if(realpathSync(path)!==path || !st.isFile() || st.uid!==process.getuid() || st.mode&0o077 || st.size>limit)
    throw Error('Use a private regular decision or signature file owned by your account.')
  return readFileSync(path)
}

export function maintenance(root,identity,view,copy){
  let pending,update,apply,operation,ownershipReview
  const componentAdmin=join(root,'tools','engine','component-admin.js')
  const distributionAdmin=join(root,'areas','E-runtime-infrastructure','distribution','component-admin.py')
  const admin=join(root,'tools','engine','recovery-admin.js')
  const instance=join(process.env.XDG_STATE_HOME||join(homedir(),'.local','state'),'parametric-platform','portable-engine')
  async function run(file,args,options){
    const controller=new AbortController()
    operation=controller
    try{return await execute(file,args,{...options,signal:controller.signal})}
    finally{operation=undefined}
  }

  async function recovery(command,...parameters){
    if(!existsSync(admin))throw Error('This installation lacks the administrative recovery tool. '+recoveryGuide)
    try{
      return await run(process.execPath,[admin,command,...(command==='identity'?[]:[instance]),...parameters],
        {env:setupEnvironment(process.env),timeout:15000,maxBuffer:1024*1024})
    }catch(error){
      if(error.name==='AbortError')throw Error('Recovery action cancelled. Inspect current status before retrying.')
      if(['status','identity'].includes(command) && error.code===2 && error.stdout)return {stdout:error.stdout}
      throw Error('Recovery '+command+' could not complete. Check the stopped Engine, private instance and enrolled identity. '+recoveryGuide)
    }
  }
  async function outer(...args){
    const {stdout}=await run(process.execPath,[componentAdmin,...args],{
      env:setupEnvironment(process.env),timeout:15000,maxBuffer:65536,
    })
    return JSON.parse(stdout)
  }
  async function inspectSelection(){
    try{
      const {stdout}=await run('python3',['-I',distributionAdmin,'inspect-selection'],{
        env:setupEnvironment(process.env),timeout:60000,maxBuffer:65536,
      })
      const result=JSON.parse(stdout)
      if(result.state==='verified' && /^[a-f0-9]{64}$/.test(result.current) &&
        (result.previous===null || /^[a-f0-9]{64}$/.test(result.previous)))
        return JSON.stringify([result.current,result.previous])
    }catch{}
    throw Error('Component selection could not be verified. Retain ownership evidence and use trusted offline assistance.')
  }

  async function status(){
    const {stdout}=await recovery('status')
    return parseStatus(stdout)
  }
  function parseStatus(stdout){
    const result=JSON.parse(stdout)
    if(result.version!==1 || !Array.isArray(result.errors) || !(result.holds===null||Array.isArray(result.holds)))
      throw Error('Unsupported recovery status response.')
    return result
  }

  async function github(args){
    // Use the operator's gh credential store. Provider credentials and explicit token
    // variables stay out of this child environment.
    const env=setupEnvironment(process.env)
    env.GH_PROMPT_DISABLED='1'
    try{
      return (await run('gh',[...args,'--repo',repository],{env,timeout:120000,maxBuffer:256*1024})).stdout
    }catch(error){
      if(error.name==='AbortError')throw Error('Release request cancelled.')
      throw Error('Release access failed. Check GitHub CLI access to '+repository+' and retry.')
    }
  }
  async function updateCommand(installer,action,args){
    try{
      const result=await run('python3',[installer,action,...args],{
        env:setupEnvironment(process.env),timeout:300000,maxBuffer:256*1024,
      })
      return JSON.parse(result.stdout)
    }catch(error){
      if(error.name==='AbortError')throw Error('Update interrupted. Check staging status before switching installations.')
      let detail
      try{detail=JSON.parse(error.stderr.trimEnd().split('\n').at(-1)).error}catch{}
      const safe=typeof detail==='string' && detail.length<=300 && !/[\p{Cc}\p{Cf}]/u.test(detail)
      throw Error('The update '+action+' failed. '+(safe?detail:'Check the trusted digest, release contents, compatibility and available storage.'))
    }
  }

  async function command(action,id,value){
    ownershipReview=undefined
    if(action==='cancel'){pending=undefined;update=undefined;apply=undefined;operation?.abort();return}
    if(action!=='confirm')pending=undefined
    if(action!=='install')update=undefined
    if(action!=='record')apply=undefined
    if(!action){
      view('Maintenance',[
        'Installed version '+(identity?.version??'source checkout'),
        'm recovery   Review execution holds and broker ownership',
        'm outer   Review Engine and maintenance ownership',
        'm lease   Review retained session broker ownership',
        'm invocation UUID   Inspect a hold or check a reviewed request for a policy change before dispatch',
        'm prepare ID or all   Collect evidence for eligible retired holds',
        'm sign /absolute/decision.json   Show trusted-terminal signing command',
        'm apply /absolute/decision.json   Review an administrator-signed decision',
        'm identity   Review administrative identity',
        'm identity setup   Show the trusted-terminal enrollment command',
        'm identity export   Save private recovery inventory for administrator review',
        'm updates   Check GitHub releases',
        'm release TAG   Review release notes and assets',
        'm download TAG   Obtain the Launcher ZIP and release checksums',
        'm update DIGEST /absolute/release-directory   Verify and review a local update',
        'm repair   View repair and rollback instructions',
      ].join('\n'))
    }else if(action==='repair'){
      const managed=componentSelection(root)
      view('Repair and rollback',[
        'Stop the Engine with 6 before repairs.',
        ...(managed?[
          'Use c inventory to inspect active components and reviewed rollback changes.',
          'Use c rollback, review the proposal, then enter c confirm.',
          'For a damaged generation, run repair with the exact verified bootstrap component-admin.py. See docs/developer/COMPONENT_MEDIA.md.',
          'Use m outer and m lease to inspect retained ownership after interrupted maintenance.',
        ]:[
          'Repair a Core Node with 7 DIGEST /absolute/product using its exact reviewed product.',
          'Repair Platform components using the matching verified release media and its installer instructions.',
          'To roll back, start the earlier versioned Launcher using that release’s documented store compatibility.',
        ]),
        'Retain application enrollment, recovery trust material, journals and receipts together with their backups.',
      ].join('\n'))
    }else if(action==='recovery'){
      const ownership=await outer('outer').catch(()=>undefined)
      const state=await status().catch(()=>undefined)
      const lease=await recovery('lease').then(({stdout})=>JSON.parse(stdout)).catch(()=>undefined)
      view('Recovery',[
        ownership?'Engine and maintenance ownership — '+ownership.state+(ownership.detail?' · '+ownership.detail:'')
          :'Engine and maintenance ownership unverified. Use m outer to inspect.',
        ...(ownership?.state==='review'?['Use m outer to review offline owner recovery.']:[]),
        lease?'Session broker — '+lease.detail:'Session broker ownership unverified. Use m lease to inspect.',
        ...(lease?.state==='review'?['Use m lease to review offline lease recovery.']:[]),
        ...(state?[
          state.holds===null?'Execution is blocked by invocation store errors.':state.holds.length?'Governed execution circuit breaker is open.':'No unresolved invocation holds reported.',
          'Installation '+state.installation,
          ...state.errors.map(error=>'Store error '+error.code),
          ...(state.holds??[]).map(item=>item.invocation_id+' · '+item.capability_id+' · '+item.execution_state+(item.disposition==='retired'?' · retired':'')),
        ]:['Invocation inventory unverified. The store may be unavailable or have no execution history yet.']),
        'Use m invocation ID to review an operation. Recovery restores governed execution availability. Application documents and prior outcomes require separate review.',
        recoveryGuide,
      ].join('\n'))
    }else if(action==='outer' || action==='lease'){
      const isOuter=action==='outer'
      const inspect=isOuter?()=>outer('outer'):async()=>JSON.parse((await recovery('lease')).stdout)
      const title=isOuter?'Engine and maintenance ownership':'Session broker ownership'
      const item=await inspect()
      if(item.state!=='review'){view(title,item.state+(item.detail?' · '+item.detail:''));return}
      if(!/^[a-f0-9]{64}$/.test(item.token??'') || !uuid.test(item.installation??'') || (isOuter&&!item.role))
        throw Error('Ownership evidence is incomplete. Retain the marker.')
      const software=isOuter && ['activate','repair','rollback','enroll'].includes(item.role)
      const selection=software?await inspectSelection():undefined
      ownershipReview=item
      view('Review retained '+title,[
        item.detail,
        'Installation '+item.installation+(isOuter?' · '+item.role:' · recorded PID '+item.pid),
        ...(software?['Verified committed component selection. Check the interrupted software action and retained staging evidence.']:[]),
        'Verify that this is the original native host and current store. Stop clients, backends, helpers and delegated work, and confirm they cannot resume.',
        'Confirmation preserves private evidence and removes the reviewed ownership marker. Use m recovery afterward to inspect remaining conditions.',
      ].join('\n'))
      return {prompts:['Type CONFIRM-LOCAL-QUIESCENCE or Cancel'],submit:async ([answer])=>{
        const accepted=ownershipReview===item && answer==='CONFIRM-LOCAL-QUIESCENCE'
        ownershipReview=undefined
        if(!accepted)throw Error('Ownership recovery cancelled. Review the current marker before retrying.')
        if(software && await inspectSelection()!==selection)throw Error('Component selection changed. Retain the marker and review again.')
        const current=await inspect()
        if(current.state!=='review' || current.token!==item.token || current.installation!==item.installation)
          throw Error('Ownership evidence changed. Review it again.')
        const result=isOuter
          ?await outer('resolve-outer',item.token,answer)
          :JSON.parse((await recovery('resolve-lease',item.token,answer)).stdout)
        if(result.state!=='removed' || (await inspect()).state!=='absent')
          throw Error('Ownership removal could not be verified. Inspect maintenance status before continuing.')
        view('Ownership removal verified','Private evidence saved at '+result.evidence+
          '\nUse m recovery to inspect remaining broker and invocation holds. Review component inventory before retrying interrupted maintenance.')
      }}
    }else if(action==='invocation'){
      if(!uuid.test(id??''))throw Error('Use m invocation followed by the exact reviewed invocation UUID or a UUID from m recovery.')
      const state=await status()
      const item=state.holds?.find(hold=>hold.invocation_id===id)
      if(!item){
        let evidence
        try{
          const {readStaleAdmissionRefusal}=await import('../../areas/B-integration-core/execution/invocation-state-store.js')
          evidence=readStaleAdmissionRefusal(join(instance,'invocations'),id)
        }catch{
          throw Error('Invocation evidence unavailable. Check the UUID and inspect m recovery.')
        }
        if(evidence?.terminal_code==='ADMISSION_STALE' && evidence.state==='explicit_failure' &&
          evidence.approval_state==='approved' && evidence.dispatch_count===0){
          view('Invocation',id+' · Security policy changed after review. The approved request was not dispatched.')
        }else{
          view('Invocation',id+' · No matching stale-policy refusal or listed hold.')
        }
        return
      }
      view('Invocation',[
        id+' · '+item.capability_id+' · '+item.execution_state,
        item.disposition==='retired'?'Retired. Historical outcome remains unknown.':'Requires review of the original outcome and retirement eligibility.',
        'Establish whether native execution or queued work could resume. Record evidence of quiescence and the exact owner authorization before an administrative decision.',
        JSON.stringify(item,null,2),recoveryGuide,
      ].join('\n'))
    }else if(action==='prepare'){
      if(id!=='all' && !uuid.test(id??''))throw Error('Use m prepare with an exact invocation ID or all.')
      requireStopped()
      const state=await status()
      const eligible=state.holds?.filter(hold=>hold.execution_state==='unknown' && hold.disposition==='retired')??[]
      const selected=id==='all'?eligible:eligible.filter(hold=>hold.invocation_id===id)
      if(state.owner_lock || state.identity.state!=='enrolled' || !selected.length)
        throw Error('No requested invocation is eligible for preparation. Review m recovery and m identity.')
      if(selected.length>8)throw Error('Prepare individual invocations when more than eight are eligible.')
      return {
        prompts:selected.flatMap(hold=>[
          'Quiescence evidence for '+hold.invocation_id,
          'Owner authorization for '+hold.invocation_id,
        ]),
        async submit(values){
          const decisions=[]
          for(const [index,hold] of selected.entries()){
            const [evidence,authorization]=values.slice(index*2,index*2+2)
            if(!evidence || !authorization || evidence.length>512 || authorization.length>512)
              throw Error('Enter evidence and authorization references of 1–512 characters each.')
            const {stdout}=await recovery('prepare',hold.invocation_id,evidence,authorization)
            const decision=JSON.parse(stdout)
            if(decision.invocation!==hold.invocation_id || decision.installation!==state.installation)
              throw Error('The prepared decision does not match the selected invocation and installation.')
            decisions.push({decision,stdout})
          }
          pending={id,decisions}
          view('Review exact recovery decisions',JSON.stringify(decisions.map(item=>item.decision),null,2)+
            '\nEnter m confirm '+id+' to save for the trusted administrator. Esc discards the draft.')
        },
      }
    }else if(action==='confirm'){
      if(!pending || pending.id!==id)throw Error('Prepare and review a decision before confirming its exact invocation ID or all.')
      const {decisions}=pending
      pending=undefined
      requireStopped()
      for(const {decision,stdout} of decisions){
        const current=await recovery('prepare',decision.invocation,decision.quiescence,decision.authorization)
        if(current.stdout!==stdout)throw Error('A recovery decision changed. Prepare and review it again.')
      }
      const directory=mkdtempSync(join(instance,'../parametric-recovery-'))
      const file=join(directory,'decision.json')
      const encoded=decisions.map(item=>Buffer.from(item.stdout).toString('base64'))
      writeFileSync(file,decisions.length===1?decisions[0].stdout:JSON.stringify({version:1,decisions:encoded}),
        {mode:0o600,flag:'wx'})
      writeFileSync(join(directory,'request.json'),JSON.stringify({version:1,decisions:encoded}),{mode:0o600,flag:'wx'})
      view('Decision prepared','Private decision '+file+
        '\nUse m sign '+file+' for same-host administration. After signing, use m apply '+file+
        '\nSee docs/developer/ENGINE_RECOVERY_IDENTITY.md in the release source.')
    }else if(action==='sign'){
      requireStopped()
      requireProtectedTool(signer)
      const file=[id,value].filter(Boolean).join(' ')
      if(!isAbsolute(file) || /[\p{Cc}\p{Cf}]/u.test(file))throw Error('Use m sign with the absolute path of a prepared decision.')
      const directory=dirname(file)
      const request=join(directory,'request.json'),response=join(directory,'response.json')
      privateInput(file,65536)
      privateInput(request,65536)
      if(lstatSync(response,{throwIfNoEntry:false}))throw Error('A signer response already exists. Review it with m apply.')
      const quote=path=>"'"+path.replaceAll("'","'\\''")+"'"
      const template=quote(join(directory,'.signature.XXXXXXXX'))
      copy('Open an independently trusted terminal as your ordinary user. Authenticate there and review the exact decision.',
        '(umask 077; response=$(/usr/bin/mktemp -- '+template+') || exit; '+
        "trap '/usr/bin/rm -f -- \"$response\"' EXIT; " +
        '/usr/bin/sudo -k -- /usr/bin/python3 -I '+signer+' < '+quote(request)+
        ' > "$response" && /usr/bin/ln -T -- "$response" '+quote(response)+')')
    }else if(action==='apply'){
      requireStopped()
      const file=[id,value].filter(Boolean).join(' ')
      if(!isAbsolute(file))throw Error('Use m apply with the absolute path of a prepared decision.')
      const directory=dirname(file)
      const bytes=privateInput(file,65536)
      const rootDecision=JSON.parse(bytes)
      const decisions=rootDecision.version===1 && Array.isArray(rootDecision.decisions)
        ? rootDecision.decisions.map(encoded=>Buffer.from(encoded,'base64')) : [bytes]
      if(!decisions.length || decisions.length>8 || decisions.some(item=>item.length>4096))
        throw Error('Invalid prepared recovery decision set.')
      const response=JSON.parse(privateInput(join(directory,'response.json'),16384))
      const state=await status()
      if(response.version!==1 || response.signer_sha256!==state.identity.sha256 || !Array.isArray(response.signatures))
        throw Error('Expected a response from the active administrative identity.')
      const records=[]
      const seen=new Set()
      for(const decisionBytes of decisions){
        const decision=JSON.parse(decisionBytes)
        if(decision.installation!==state.installation || !uuid.test(decision.invocation??'') || seen.has(decision.invocation))
          throw Error('A decision does not match this installation or is duplicated.')
        seen.add(decision.invocation)
        if(state.receipts.some(receipt=>receipt.invocation_id===decision.invocation))continue
        if(!state.holds?.some(hold=>hold.invocation_id===decision.invocation && hold.disposition==='retired'))
          throw Error('A decision does not match an eligible hold.')
        const encoded=response.signatures.find(entry=>entry?.invocation===decision.invocation)?.signature
        if(typeof encoded!=='string' || !/^[A-Za-z0-9+/]{86}==$/.test(encoded))
          throw Error('Expected the administrator signature for '+decision.invocation+'.')
        const signed=Buffer.from(encoded,'base64')
        if(signed.length!==64 || signed.toString('base64')!==encoded)throw Error('Malformed administrator signature.')
        records.push({decision,decisionBytes,signed})
      }
      if(!records.length)throw Error('These invocations already have verified receipts. Check m recovery.')
      const confirmation=records.length===1?records[0].decision.invocation:'all'
      apply={confirmation,records}
      view('Review signed decisions','Administrative signer SHA-256 '+response.signer_sha256+'\n'+
        JSON.stringify(records.map(item=>item.decision),null,2)+
        '\nEnter m record '+confirmation+' to apply and verify these exact decisions. Esc cancels.')
    }else if(action==='record'){
      if(!apply || apply.confirmation!==id)throw Error('Review the signed decisions before recording the displayed selection.')
      const {records}=apply
      apply=undefined
      requireStopped()
      const directory=mkdtempSync(join(instance,'../parametric-apply-'))
      let completed=0
      try{
        for(const {decision,decisionBytes,signed} of records){
          const file=join(directory,decision.invocation+'.json'),signature=join(directory,decision.invocation+'.sig')
          writeFileSync(file,decisionBytes,{mode:0o600,flag:'wx'})
          writeFileSync(signature,signed,{mode:0o600,flag:'wx'})
          await recovery('apply',file,signature)
          completed++
        }
      }catch(error){
        throw Error('Recovery stopped after '+completed+' of '+records.length+' applications. '+error.message)
      }finally{rmSync(directory,{recursive:true})}
      const state=await status()
      if(state.errors.length || records.some(({decision})=>!state.receipts.some(receipt=>receipt.invocation_id===decision.invocation)))
        throw Error('Acceptance verification needs review. Check m recovery before retrying.')
      view('Acceptance verified',records.map(({decision})=>'Receipt verified for '+decision.invocation).join('\n')+
        '\nHistorical outcomes remain unknown.\n'+
        (state.holds?.length?'Review remaining holds with m recovery.':'Use 5 execute to resume governed operation.'))
    }else if(action==='identity'){
      if(id==='setup'){
        requireStopped()
        requireProtectedTool(identitySetup)
        copy('In an independently trusted terminal, authenticate and review Recovery Identity setup.',
          '/usr/bin/sudo -k -- /usr/bin/python3 -I '+identitySetup)
        return
      }
      if(id==='export'){
        requireStopped()
        const {stdout}=await recovery('status')
        const state=parseStatus(stdout)
        if(state.owner_lock || state.errors.length || state.identity.state!=='enrolled')
          throw Error('Resolve reported status and identity issues before exporting an inventory for rotation.')
        const directory=mkdtempSync(join(instance,'../parametric-recovery-'))
        const file=join(directory,'status.json')
        writeFileSync(file,stdout,{mode:0o600,flag:'wx'})
        view('Private identity inventory',file+'\nSHA-256 '+createHash('sha256').update(stdout).digest('hex')+'\n'+recoveryGuide)
        return
      }
      const {stdout}=await recovery('identity')
      const state=JSON.parse(stdout)
      if(!['enrolled','unenrolled','invalid'].includes(state.identity?.state))throw Error('Unsupported recovery identity response.')
      view('Recovery identity',[
        'Identity '+state.identity.state,
        ...(state.identity.sha256?['Public key SHA-256 '+state.identity.sha256]:[]),
        'Deployment uses a separately controlled administrative key. The Engine host uses its trusted public key.',
        state.identity.state==='enrolled'?'Host verification identity available. The administrator controls signing availability.':'Host verification identity unavailable. Use m identity setup for a new local identity or contact the trusted administrator.',
        'Use the supported administrative procedure for private backup, restoration, additional host enrollment and rotation.',
        recoveryGuide,
      ].join('\n'))
    }else if(action==='updates'){
      if(!identity)throw Error('Check updates from an installed Launcher.')
      const current=releaseVersion(identity.version)
      const releases=JSON.parse(await github(['release','list','--limit','30','--json','tagName,isDraft']))
      const candidates=releases.filter(release=>{
        const version=releaseVersion(release.tagName)
        return !release.isDraft && version && current && version[0]===current[0] && newer(version,current)
      })
      view('Updates',[
        'Installed '+identity.version,
        ...(candidates.length?candidates.map(candidate=>candidate.tagName):['No newer releases found in the checked set.']),
        'Use m release TAG to inspect a candidate. The installer validates package compatibility.',
      ].join('\n'))
    }else if(action==='release'){
      if(!releaseVersion(id??''))throw Error('Use m release TAG with a Platform release version.')
      const release=JSON.parse(await github(['release','view',id,'--json','tagName,body,assets,isDraft']))
      if(release.isDraft || release.tagName!==id)throw Error('Expected the exact published release tag.')
      view('Release '+id,[(release.body??'').slice(0,12000),...release.assets.map(asset=>asset.name)].join('\n'))
    }else if(action==='download'){
      if(!releaseVersion(id??''))throw Error('Use m download TAG with the exact reviewed release tag.')
      const release=JSON.parse(await github(['release','view',id,'--json','tagName,assets,isDraft']))
      const name='parametric-launcher-'+id.replace(/^v/,'')+'.zip'
      if(release.isDraft || release.tagName!==id || !release.assets.some(asset=>asset.name===name))
        throw Error('The exact release has no supported Launcher ZIP.')
      const cache=process.env.XDG_CACHE_HOME||join(homedir(),'.cache')
      if(!isAbsolute(cache))throw Error('Use an absolute XDG cache directory.')
      mkdirSync(cache,{recursive:true,mode:0o700})
      const directory=mkdtempSync(join(cache,'parametric-release-'))
      try{
        const nodes=release.assets.map(asset=>asset.name)
          .filter(asset=>/^parametric-node-[a-z0-9.-]+-[0-9][a-z0-9.-]*\.zip$/.test(asset))
        await github(['release','download',id,...[name,'SHA256SUMS','RELEASE-NOTES.md',...nodes].flatMap(asset=>['--pattern',asset]),'--dir',directory])
      }catch(error){rmSync(directory,{recursive:true});throw error}
      view('Release downloaded','Release directory '+directory+
        '\nObtain the trusted SHA-256 of SHA256SUMS from the release owner. Then use m update DIGEST '+directory)
    }else if(action==='update'){
      if(!identity || !/^[a-f0-9]{64}$/.test(id??'') || !isAbsolute(value??''))
        throw Error('Use m update with the independently trusted SHA256SUMS digest and an absolute release directory.')
      requireStopped()
      const installer=join(root,'areas','E-runtime-infrastructure','distribution','update-admin.py')
      if(!existsSync(installer))throw Error('This Launcher has no staged update helper. Use the reviewed release installer from verified local media.')
      const args=[root,id,value]
      const candidate=await updateCommand(installer,'check',args)
      if(typeof candidate.version!=='string' || !releaseVersion(candidate.version))
        throw Error('The staged installer returned an invalid release version.')
      update={installer,args,version:candidate.version}
      view('Review update','Current '+identity.version+' · Candidate '+candidate.version+
        '\n'+(candidate.notes??'Review the release notes for this version.')+
        '\nEnter m install '+candidate.version+' to stage the update. Esc cancels.')
    }else if(action==='install'){
      if(!update || update.version!==id)throw Error('Review the verified update and confirm its exact version.')
      const {installer,args,version}=update
      update=undefined
      requireStopped()
      const result=await updateCommand(installer,'install',[...args,version])
      if(result.version!==version || !isAbsolute(result.start??''))
        throw Error('Check the staged installation and its versioned startup command before switching.')
      view('Update staged','Installed '+result.version+'\nStart '+result.start+
        '\nRun version in that Launcher and check the selected Node with n. Keep the current installation available for supported rollback.')
    }else throw Error('Use m to list maintenance commands.')
  }
  return command
}
