import {localNodeCommands} from './local-nodes.js'
import {installationPolicy,refreshDiagnostic,securityNotice,securityPanel} from './security-status.js'
import {execFile} from 'node:child_process'
import {existsSync,lstatSync,readFileSync,realpathSync} from 'node:fs'
import {homedir} from 'node:os'
import {isAbsolute,join,resolve} from 'node:path'
import {promisify} from 'node:util'

const run=promisify(execFile)
const digest=/^[0-9a-f]{64}$/
const githubRelease=/^github:v\d+\.\d+\.\d+(?:-[a-z0-9]+(?:[.-][a-z0-9]+)*)?$/

export function componentSelection(installation,env=process.env){
  const data=env.XDG_DATA_HOME||join(homedir(),'.local','share')
  if(!isAbsolute(data))throw Error('XDG_DATA_HOME must be absolute.')
  const root=join(data,'parametric-platform','components')
  const file=join(root,'active.json')
  const generations=join(root,'generations')+'/'
  const managed=resolve(installation).startsWith(generations)
  const stat=lstatSync(file,{throwIfNoEntry:false})
  if(!stat){
    if(managed)throw Error('Active component selection is missing. Use the stable Launcher entry to inspect maintenance.')
    return
  }
  if(!stat.isFile() || stat.uid!==process.getuid() || stat.mode&0o022 || stat.size>4096 || realpathSync(file)!==file)
    throw Error('Active component selection cannot be verified.')
  const value=JSON.parse(readFileSync(file,'utf8'))
  const fields=Object.keys(value??{}).sort().join(',')
  const legacy=value?.format===1 && fields==='current,format,previous'
  const finiteSelection=(value?.format===2 || value?.format===3) && fields==='current,format,minimum_reader,policy,previous' &&
    value.minimum_reader===value.format-1
  const dualReader=value?.format===4 && fields==='admission_reader,current,format,minimum_reader,policy,previous' &&
    value.admission_reader===2 && [1,2].includes(value.minimum_reader)
  const managedPolicy=(finiteSelection || dualReader) && Object.keys(value.policy??{}).sort().join(',')==='revision,sha256' &&
    Number.isSafeInteger(value.policy.revision) && value.policy.revision>0 && typeof value.policy.sha256==='string' && digest.test(value.policy.sha256)
  if(!(legacy || managedPolicy) ||
    typeof value.current!=='string' || !digest.test(value.current) ||
    (value.previous!==null && (typeof value.previous!=='string' || !digest.test(value.previous) || value.previous===value.current)))
    throw Error('Active component selection is invalid.')
  return {...value,root,stale:resolve(installation)!==join(generations,value.current)}
}

export function assertCurrentComponents(installation){
  if(componentSelection(installation)?.stale)
    throw Error('This Launcher is stale. Stop any owned Engine and reopen the stable parametric-launcher entry.')
}

export function componentCommands(installation,view,report,owns,trace=()=>{}){
  const script=join(installation,'areas','E-runtime-infrastructure','distribution','component-admin.py')
  let job
  let review
  let proposal

  async function invoke(args,signal){
    if(!existsSync(script))throw Error('Use the verified standalone release helper to migrate this installation into component maintenance.')
    const {setupEnvironment}=await import('./setup-runner.js')
    try{
      const env=setupEnvironment(process.env)
      // The private acquisition helper passes these only to the authenticated gh process.
      for(const key of ['DBUS_SESSION_BUS_ADDRESS','GH_CONFIG_DIR']){
        if(process.env[key])env[key]=process.env[key]
      }
      const {stdout}=await run('python3',['-I',script,...args],{
        env,timeout:300000,maxBuffer:512*1024,signal,
      })
      return JSON.parse(stdout)
    }catch(error){
      if(error.name==='AbortError')throw Error('Component preparation cancelled.')
      const message=error.stderr?.trim().split('\n').at(-1)
      let parsed
      try{parsed=JSON.parse(message)}catch{}
      if(['activate','rollback'].includes(args[0]) && parsed?.code==='ADMISSION_WITHDRAWN' &&
        typeof parsed.edition==='string' && /^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/.test(parsed.edition) && parsed.edition.length<=160){
        const edition=parsed.edition
        throw Object.assign(Error('Component withdrawn'),{withdrawnEdition:edition})
      }
      if(args[0].startsWith('local-'))throw Error('Local Node management failed. Inspect local Nodes before continuing.')
      const detail=parsed?.error
      if(typeof detail==='string' && detail.length<=500 && !/[\p{Cc}\p{Cf}]/u.test(detail))throw Error(detail)
      throw Error('Component maintenance failed. Inspect component inventory before retrying.')
    }
  }

  const local=localNodeCommands(invoke,view,owns)

  async function availability(pin,source){
    const selection=componentSelection(installation)
    const available=await invoke(['available',source,pin])
    if(available.state!=='available')throw Error('Component availability could not be verified.')
    const head=available.admission
    const rows=available.nodeOffers
    const verified=selection && !selection.stale && head?.mode==='official-pnap' && head.index_sha256===pin &&
      head.revision===selection.policy?.revision && Number.isSafeInteger(head.revision) && head.revision>0 &&
      digest.test(head.sha256) && head.sha256===selection.policy.sha256 &&
      Array.isArray(rows) && rows.every(row=>/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/.test(row?.edition) && digest.test(row.receipt)) &&
      new Set(rows.map(row=>row.edition)).size===rows.length && Array.isArray(available.blockers) && !available.blockers.length
    return {available,offers:verified?rows:[],current:selection?.current,head,pin,source}
  }

  function changes(candidate){
    return (candidate?.changes??[]).map(({component,before,after})=>
      component+' · '+(before??'absent')+' → '+(after??'absent'))
  }

  return async function components(action,arg,value,offerReview){
    if(action==='local'){
      if(!arg)return local.list()
      if(arg==='review')return local.review(value)
      if(arg==='evidence')return local.evidence(value)
      if(['activate','revoke'].includes(arg))return local.reviewChange(arg,value)
      if(['trust','confirm'].includes(arg))return local.confirm(arg,value)
      throw Error('Use c local to inspect local Nodes.')
    }
    if(action==='import'){
      if(arg)return local.stage(arg)
      return {prompts:['Absolute path to the unsigned Core Node ZIP'],submit:([path])=>local.stage(path)}
    }
    if(action==='security'){securityPanel(view,installationPolicy(),installation);return}
    if(action==='refresh'){
      const requireInstalled=()=>{
        const selection=componentSelection(installation)
        if(!selection || selection.stale)throw Error('Open the installed ~/.local/bin/parametric-launcher to refresh security status.')
      }
      requireInstalled()
      return {
        prompts:['Absolute path to the offline security status file','Independently authenticated status SHA-256',
          'Absolute detached signature path (Enter submits the packet for refresh)'],
        submit:async ([source,pin,signature])=>{
          if(!isAbsolute(source) || !digest.test(pin) || !isAbsolute(signature))
            throw Error('Use absolute packet and signature paths and an independently authenticated lowercase SHA-256.')
          requireInstalled()
          const {setupEnvironment}=await import('./setup-runner.js')
          let message
          try{
            const {stdout,stderr}=await run('/usr/bin/python3',['-I','-B',script,'refresh-offline',source,pin,signature],{
              env:setupEnvironment(process.env),timeout:300000,maxBuffer:4096
            })
            message=refreshDiagnostic(0,stdout,stderr,pin)
          }catch(error){message=refreshDiagnostic(error.killed || error.signal?null:error.code,error.stdout,error.stderr,pin)}
          view('Security refresh',message,[{label:'Inspect security',command:'c security'},{label:'Inspect recovery',command:'m recovery'}])
        }
      }
    }
    if(action==='dismiss'){proposal=undefined;if(arg!=='keep-local')local.dismiss();return}
    if(action==='back'){local.dismiss();proposal=undefined;review=undefined;return}
    if(action==='browse'){
      review=undefined
      const inventory=await invoke(['inventory'])
      const pin=arg || inventory.trustedIndex
      const source=value || inventory.trustedSource
      if(!pin || !source)return {
        prompts:['Publisher-supplied component index SHA-256','Release (github:vVERSION) or absolute offline media directory'],
        submit:([digest,location])=>components('available',digest,location)
      }
      return components('available',pin,source)
    }
    if(action==='offer'){
      const frozen=review
      review=undefined
      if(!frozen?.offers.some(row=>row.edition===arg))throw Error('Available Nodes changed. Browse again.')
      return components('add',arg,frozen.pin+' '+frozen.source,frozen)
    }
    if(action==='cancel'){local.dismiss();job?.abort();proposal=undefined;review=undefined;return}
    if(!action || action==='inventory'){
      const inventory=await invoke(['inventory'])
      const plans=inventory.proposals??[]
      const notice=securityNotice(installationPolicy())
      const actions=[{label:'Browse official Nodes',command:'c browse'},{label:'Import Node ZIP',command:'c import'},{label:'Local development Nodes',command:'c local'},{label:'Security status',command:'c security'},...plans.map(plan=>({
        label:'Review '+(changes(plan).join(', ') || plan.generation.slice(0,12)),command:'c activate '+plan.generation
      })),...(inventory.previous?[{label:'Review rollback',command:'c rollback'}]:[])]
      view('Components',[
        'Active generation '+(inventory.current??'none'),
        ...(notice?[notice+' See c security for refresh steps.']:[]),
        'Previous generation '+(inventory.previous??'none'),
        ...(job?['Background preparation is running. Use c cancel to interrupt it.']:[]),
        ...Object.entries(inventory.components?.componentSources??{}).map(([file,metadata])=>file+' · '+metadata.version),
        ...(inventory.nodes??[]).map(node=>node.edition+' · '+(node.withdrawn?'withdrawn':'installed')),
        ...((inventory.proposals??inventory.prepared?.map(generation=>({generation}))??[]).flatMap(plan=>
          ['Prepared '+plan.generation,...changes(plan)])),
        ...(inventory.rollbackProposal?['Rollback '+inventory.rollbackProposal.generation,...changes(inventory.rollbackProposal)]:[]),
        owns()?'Stop the owned Engine with 6 before activation or rollback.':'Activation and rollback require the Engine maintenance gate.',
        'c browse — browse Nodes from the trusted installation source',
        'Select a prepared change to review it before activation. See /help for advanced commands.',
      ].join('\n'),actions)
      return
    }
    if(action==='available'){
      review=undefined
      if(!digest.test(arg??'') || !(isAbsolute(value??'') || githubRelease.test(value??'')))
        throw Error('Supply the independently trusted component-index.json SHA-256 and an absolute media directory or github:vVERSION.')
      review=await availability(arg,value)
      const {available,offers:eligible}=review
      const actions=eligible.map(node=>({label:'Prepare '+node.edition,command:'c offer '+node.edition}))
      view('Available components',[
        ...changes(available),
        ...eligible.map(node=>node.edition+' · receipt '+node.receipt),
        ...(eligible.length?['Official PNAP · revision '+review.head.revision+' · '+review.head.sha256]:[]),
        ...(available.blockers??[]).map(reason=>'Blocked · '+reason),
        ...(eligible.length?['Choose Prepare or enter c offer EDITION to stage it. Activation follows a separate review.']:
          available.blockers?.length?['Browse a compatible index to continue.']:['No additional PNAP-admitted editions verified. Inspect c security or use the independently verified offline status packet.']),
      ].join('\n'),actions)
      return
    }
    if(['prepare','add','withdraw','restore'].includes(action)){
      const flags=[]
      if(action!=='prepare'){
        if(!/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/.test(arg??''))throw Error('Supply the exact Node edition.')
        flags.push('--'+action+'-node',arg)
        const match=/^(\S+)\s+(.+)$/.exec(value??'')
        arg=match?.[1]
        value=match?.[2]
      }
      if(job)throw Error('Component preparation is already running.')
      if(!digest.test(arg??'') || !(isAbsolute(value??'') || githubRelease.test(value??'')))
        throw Error('Supply the independently trusted component-index.json SHA-256 and an absolute media directory or github:vVERSION.')
      if(action==='add'){
        const edition=flags[1]
        const frozen=offerReview??await availability(arg,value)
        const current=componentSelection(installation)
        if(!frozen.offers.some(row=>row.edition===edition) || !current || current.stale || current.current!==frozen.current ||
          current.policy?.revision!==frozen.head?.revision || current.policy?.sha256!==frozen.head?.sha256)
          throw Error('Official Node offer unavailable or changed. Browse again and inspect c security.')
        flags.push('--expected-current',frozen.current,'--expected-policy-revision',String(frozen.head.revision),'--expected-policy-sha256',frozen.head.sha256)
      }
      const media=[value,arg]
      const controller=new AbortController()
      job=controller
      proposal=undefined
      trace('requested')
      const started=Date.now()
      const progress=setInterval(()=>report('Component preparation still running · '+Math.floor((Date.now()-started)/1000)+'s.'),15000)
      invoke(['prepare',...media,...flags],controller.signal)
        .then(result=>{
          trace('prepared')
          report('Prepared generation '+result.generation+'. Select Review prepared or use c activate to review changes.')
        })
        .catch(error=>{trace(controller.signal.aborted?'cancelled':'blocked');report(error.message)})
        .finally(()=>{clearInterval(progress);job=undefined})
      view('Component preparation','Preparation started in the background. Use c activate after it finishes or c cancel to interrupt it.',[{label:'Review prepared',command:'c activate'},{label:'Inventory',command:'c inventory'}])
      return
    }
    if(action==='activate'||action==='rollback'){
      if(job)throw Error('Wait for component preparation to finish.')
      const current=componentSelection(installation)
      if(!current)throw Error('Complete migration using the reviewed standalone helper first.')
      const inventory=await invoke(['inventory'])
      if(inventory.current!==current.current)throw Error('Active component selection changed. Reload component inventory.')
      if(action==='rollback' && !inventory.previous)throw Error('No previous component generation is available.')
      if(action==='activate' && !arg){
        if(inventory.prepared?.length!==1){
          if(!inventory.prepared?.length)throw Error('No prepared generation is available. Use c browse to prepare a Node.')
          return components('inventory')
        }
        arg=inventory.prepared[0]
      }
      if(action==='activate' && (!digest.test(arg??'') || !inventory.prepared?.includes(arg)))
        throw Error('Supply a complete prepared generation ID listed by c inventory.')
      proposal={args:action==='activate'?[action,arg]:[action],current:current.current,policy:current.policy,installed:inventory.nodes?.filter(n=>!n.withdrawn).map(n=>n.edition)}
      const candidate=action==='activate'?inventory.proposals?.find(plan=>plan.generation===arg):inventory.rollbackProposal
      view('Confirm component selection',[
        'Current '+current.current,'Proposed '+(action==='activate'?arg:inventory.previous),...changes(candidate),
        'Stop the Engine, then select Confirm or enter c confirm.',
      ].join('\n'),[{label:action==='activate'?'Confirm activation':'Confirm rollback',command:'c confirm'}])
      return
    }
    if(action!=='confirm'||!proposal)throw Error('Use c inventory to review available component commands.')
    if(job || owns())throw Error('Wait for preparation and stop the owned Engine before changing components.')
    const {args,current,policy,installed}=proposal
    proposal=undefined
    assertCurrentComponents(installation)
    const latest=componentSelection(installation)
    if(latest?.policy?.revision!==policy?.revision || latest?.policy?.sha256!==policy?.sha256)
      throw Error('Security policy changed. Review the component selection again.')
    if(latest?.current!==current)throw Error('Active component selection changed. Review the proposal again.')
    const expected=['--expected-current',current]
    if(policy)expected.push('--expected-policy-revision',String(policy.revision),'--expected-policy-sha256',policy.sha256)
    let result
    try{result=await invoke([...args,...expected])}catch(error){
      const edition=error.withdrawnEdition
      if(!edition)throw error
      const next=installed?.includes(edition)?'Prepare a composition without this active edition using c withdraw '+edition+' PIN SOURCE.':
        installed?'Prepare a new target from the current selection without adding '+edition+'.':
        'Check c inventory. Withdraw the edition explicitly if active, or prepare a new target without adding it.'
      view('Withdrawn component',[
        'The reviewed target includes withdrawn edition '+edition+'.',next,
        'Verify the component-index PIN and SOURCE independently for the intended composition.',
        'Inspect c inventory, review the new generation with c activate GENERATION, then use c confirm.'
      ].join('\n'),[{label:'Inventory',command:'c inventory'},{label:'Security status',command:'c security'}])
      return
    }
    trace('activated')
    view('Component selection changed','Active '+result.generation+'\nReopen the stable parametric-launcher entry.')
  }
}
