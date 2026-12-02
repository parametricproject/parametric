import {nodeOffer,requireNode,trustLabel,withNodeAdmission} from './official-admission.js'
import {fileURLToPath} from 'node:url'
import {checkedConnection} from './connect-session.js'
import {diagnosticBuffer} from './diagnostics.js'
import {inferenceReadiness} from './inference-readiness.js'
import {assertCurrentComponents,componentCommands} from './components.js'
import {engineControls} from '../engine/launcher-control.js'
import {operatorProfiles} from './profiles.js'
import {profilePanel} from './profile-panel.js'
import {admissionTerm,installationPolicy,securityNotice} from './security-status.js'
import {toolsPanel} from './tools-panel.js'
import {installedNode,installedNodes,installation} from './installed-nodes.js'
import {applicationSetup} from './application-setup.js'
import {requireStopped,runSetup} from './setup-runner.js'
import {desktopTerminal,openClient} from './client-terminal.js'
import {maintenance} from './maintenance.js'
import {createScreen} from './screen.js'
import {existsSync,readFileSync} from 'node:fs'
import {createInterface} from 'node:readline'

const diagnostics=diagnosticBuffer()
diagnostics.record('launcher','opened')
const profiles=operatorProfiles()
const engines=engineControls(profiles)
const managed=/\/components\/generations\/[a-f0-9]{64}$/.test(installation)
const action=(command,label)=>({command,label})
const mainActions=[
  action('1','1 Connect (AI client)'),action('2','2 Application (setup and start)'),action('3','3 Agent (assigned Primary)'),
  action('4','4 Refresh (inspect connection)'),action('5','5 Engine (choose mode)'),action('6','6 Stop (owned Engine)'),
  action('n','n Nodes (select edition)'),action('a','a Area A (profiles)'),
  action('t','t Tools (capabilities and permissions)'),action('s','s Settings (preferences)'),action('m','m Maintenance (updates and recovery)'),
  action('c','c Components (manage software)'),action('/help','/help (command reference)'),action('logs','logs (diagnostics)'),
  action('review','review (pending request)'),action('0','0 Exit (close Launcher)')
]
const navigation=mainActions.map(item=>item.label)
function help(){
  info('Command reference',[
    ...navigation,
    'Use Tab or arrows on an empty command line, then Enter. Click a button or type its command. Esc or back returns. Page Up/Down and the wheel scroll.',
    '1 open | copy — open the selected AI client or show its checked command. Start an owned Engine first. 1 probe checks the selected provider.',
    '2 setup | start | live (alias check) — review enrollment, review native startup or check the selected application. Additional application-specific controls are listed by its panel.',
    '3 — inspect the assigned Primary. 4 — refresh application status. Select an edition with n NODE@VERSION first.',
    '5 — inspect supported modes. 5 native — discovery. 5 execute or 5 native execute — governed execution after setup. 6 stops the owned Engine.',
    't inspect EDITION [CAPABILITY] — inspect an installed edition without selecting it for execution.',
    't policy CAPABILITY — inspect effective policy on the owned Engine. t ask CAPABILITY or t block CAPABILITY drafts the change from that view. Use --all in place of CAPABILITY to inspect and change the exact displayed session group. Enter review for independent confirmation.',
    'review — inspect the exact pending request; use the independent presenter when required.',
    'a new — create a profile. a use HARNESS NAME — select it. a import HARNESS NAME /absolute/provider.json — import a restricted declaration.',
    'a show NAME | a edit NAME | a delete NAME — inspect, edit or review deletion. a confirm NAME confirms a reviewed deletion. Configure a harness executable and a provider separately.',
    't [CAPABILITY] — inspect registered tools and permissions; select an entry for its arguments and restrictions.',
    's 15 | 30 | 60 | indefinite — configure review timing for the next Engine. s desktop | terminal — choose the review presenter.',
    'c local evidence ZIP_SHA256 — choose receipt-bound review JSON and inspect its declarations.',
    'c local trust ZIP_SHA256 — confirm the displayed local trust review. c local activate|revoke ZIP_SHA256 — review activation or removal, then c local confirm ZIP_SHA256.',
    'c local — inspect staged Nodes. c local review ZIP_SHA256 — review the exact unsigned package.',
    'c import [ABSOLUTE_ZIP] — stage an unsigned Core Node for local review.',
    'c browse [PIN SOURCE] — list eligible Node editions. c offer EDITION — prepare a listed Node. SOURCE is github:vVERSION or an absolute media directory. Obtain PIN independently from the publisher.',
    'c security — inspect authenticated installation status, expiry and refresh steps. c refresh — submit a signed offline status packet to the installed manager.',
    'c inventory — see exact identities and prepared changes. c available PIN SOURCE — inspect an authenticated index. c prepare PIN SOURCE — stage compatible changes.',
    'c add|withdraw|restore EDITION PIN SOURCE — stage a Node change. c activate [GENERATION] or c rollback — review the selection. c confirm — activate the reviewed selection. c cancel — interrupt preparation or discard review.',
    'Example: c browse, select Prepare for the desired edition, then c activate and c confirm. Reopen the permanent Launcher after activation.',
    'm updates | release TAG | download TAG — discover releases, inspect notes or obtain legacy media with authenticated GitHub CLI. m repair — repair guidance.',
    'm recovery | outer | lease — inspect holds or retained ownership. m invocation ID — inspect a hold or check a reviewed invocation UUID for a policy change before dispatch. m identity [setup|export] — inspect, enroll or export administrative identity.',
    'm prepare ID|all, then m confirm ID|all — review recovery evidence and save a decision draft. m sign FILE — show trusted signing command. m apply FILE, then m record CONFIRMATION — verify and record reviewed signed decisions. Use absolute paths.',
    'logs [export] — view or privately export sanitized diagnostics. version — inspect the installed release. cancel — cancel current input. 0 — exit.'
  ].join('\n'))
}
const identityFile=new URL('../../installation-identity.json',import.meta.url)
const identity=existsSync(identityFile)?JSON.parse(readFileSync(identityFile,'utf8')):null
const heading=identity?'Parametric '+identity.platform+' | '+identity.version+' | '+identity.checkpoint.slice(0,12):'Parametric | source checkout'
const productFile=new URL('../../launcher-product.json',import.meta.url)
const modular=existsSync(productFile)
const product=modular?JSON.parse(readFileSync(productFile,'utf8')):{}
// Editions predating the runtime inventory exposed both explicit commands.
const modes=product.engineModes??['native']
const validModes=Array.isArray(modes) && modes.includes('native') && modes.every(mode=>['native','podman'].includes(mode))
let selectedNode
function nodeList(){
  let unavailable=false
  const nodes=installedNodes(installation,message=>{unavailable=true;console.error(message)})
  for(const [id,node] of nodes){
    const admission=nodeOffer(node)
    if(['expiring','expired'].includes(admission.validity_state))console.log(id+' · '+admissionTerm(admission))
    if(admission.disposition!=='admitted'){nodes.delete(id);unavailable=true;console.log(id+' · '+admission.code+' · See c security.')}
  }
  const status=unavailable?'No eligible Core Nodes.':'No installed Core Nodes.'
  const next='Use c inventory for read-only inspection or c browse for official editions. Use c local for local development Nodes.'
  return {nodes,empty:status+' '+next}
}
async function selectNode(id,remember=false){
  if(engines.owns())throw Error('Stop the Engine before changing Node selection')
  if(id)requireStopped()
  const {nodes,empty}=nodeList()
  if(!id){
    const saved=profiles.nodeSelection()
    if(saved && nodes.has(saved))id=saved
    else if(nodes.size===1)id=nodes.keys().next().value
  }
  if(id && !nodes.has(id)){selectedNode=undefined;throw Error('Requested Node unavailable. No Node selected.')}
  if(remember && id)profiles.nodeSelection(id)
  selectedNode=nodes.get(id)
  console.log(selectedNode?'Selected '+selectedNode.id+' | '+selectedNode.spec.agent.identity+' | '+trustLabel(selectedNode.domain)+' | 2 Application setup':
    nodes.size?'Choose n NODE@VERSION':empty)
}
async function useOriginalPanel(use){
  if(!selectedNode)return
  const current=installedNode(selectedNode.id)
  if(current.binding!==selectedNode.binding || current.domain!==selectedNode.domain || current.receipt!==selectedNode.receipt || current.head?.sha256!==selectedNode.head?.sha256)throw Error('Node binding changed. Select the reviewed edition again.')
  return withNodeAdmission(current,{edition:current.id,action:'panel',caller:fileURLToPath(current.panel)},async recheck=>{
    recheck()
    const panel=await import(current.panel)
    recheck()
    return use(panel)
  })
}
let preferences=profiles.settings(),screen,terminal,finish,busyTask
let maintenanceInput,backTarget
let exiting=false
const done=new Promise(resolve=>{finish=resolve})
function status(){
  const s=engines.status()
  return 'Engine '+s.engine+' | '+preferences.harness+' / '+(preferences.profile??'select profile')+ '\nModule '+(s.module??selectedNode?.spec.application.identity??'none')+' | Agent '+(s.agent??selectedNode?.spec.agent.identity??'none')+'\nReview '+(s.pending??'idle')+' | '+preferences.presenter+' | '+(s.reviewPolicy??(s.execution?'discovery only':'no confirmed review policy'))
}
function info(title,lines,choices){
  const contextual={
    'Connect':[action('1 open','Open client'),action('1 copy','Show command'),action('1 probe','Check provider')],
    'Operator settings':['15','30','60','indefinite','terminal','desktop'].map(value=>action('s '+value,value)),
    'Diagnostics':[action('logs export','Export diagnostics')],
    'Maintenance':['recovery','outer','lease','identity','updates','repair'].map(value=>action('m '+value,value)),
    'Recovery':['outer','lease','identity'].map(value=>action('m '+value,value))
  }
  const parents={'Staged Node':'c local','Review local Node':'c local','Local development Nodes':'c','Local Node decision':'c local','Review local activation':'c local','Review local removal':'c local','Security refresh':'c security','Installation security':'c','Withdrawn component':'c','Available components':'c','Confirm component selection':'c','Component preparation':'c',
    'Delete profile':'a','Provider readiness':'a','Recovery':'m','Recovery identity':'m','Repair and rollback':'m',
    'Invocation':'m recovery','Updates':'m','Components':undefined}
  backTarget=parents[title]??(title.startsWith('Profile ')?'a':choices?.some(item=>item.command==='t')?'t':undefined)
  const actions=choices??contextual[title]??[]
  if(screen)screen.view(title,lines,false,[...actions,action('back','Back')])
  else console.log(lines+'\n'+actions.map(item=>item.label+' ['+item.command+']').join('  ')+'\nback — return')
}
const maintain=maintenance(installation,identity,(title,body)=>info(title,body.replace(/[\x00-\x09\x0b-\x1f\x7f-\x9f\p{Cf}]/gu,'?')),(instruction,command)=>{
  if(screen)screen.copy(command,instruction)
  else console.log(instruction+'\n'+command)
})
const components=componentCommands(installation,info,(...args)=>console.log(...args),engines.owns,state=>diagnostics.record('stage',state))
async function installedEngine(arg,rest){
  if(!validModes)throw Error('Invalid Launcher runtime inventory. Repair the Launcher from its reviewed media.')
  if(!arg){
    const running=engines.status()
    const choices=['Engine '+running.engine+(running.reviewPolicy?' | '+running.reviewPolicy:'')]
    const admitted=selectedNode && nodeOffer(selectedNode).disposition==='admitted'
    const actions=[]
    if(admitted && !engines.owns()){
      choices.push('5 execute — start native Engine with independent review','5 native — discovery only')
      actions.push(action('5 native','Discover'),action('5 execute','Start governed Engine'))
    }
    if(running.lastStartupBlocker)choices.push(running.lastStartupBlocker)
    if(!admitted)choices.push('Use n to select an admitted Node. Inspect c security or c local.')
    else if(!preferences.profile)choices.push('Use a to configure or select an Area A profile.')
    else if(!engines.owns())choices.push('Use 2 live to check application readiness before starting the Engine.')
    if(engines.owns())choices.push('6 — stop the owned Engine before changing mode')
    info('Engine',choices.join('\n'),actions);return
  }
  if(arg==='podman')throw Error('Use 5 native for the official PNAP installation.')
  if(engines.owns())throw Error('The Launcher already owns an Engine. Use 1 to connect or 6 to stop it.')
  const args=arg==='execute'?['native','execute',...rest]:[arg,...rest]
  const [mode,operation]=args
  if(!modes.includes(mode) || args.length>2 || (operation && operation!=='execute'))
    throw Error('Use 5 for the Engine commands available in this installation.')
  if(!selectedNode)throw Error('Install and select a Core Node first')
  const current=installedNode(selectedNode.id)
  if(current.binding!==selectedNode.binding || current.domain!==selectedNode.domain || current.receipt!==selectedNode.receipt || current.head?.sha256!==selectedNode.head?.sha256)throw Error('Node binding changed. Select the reviewed edition again.')
  requireNode(current)
  if(mode==='native' && !existsSync(new URL('../engine/serve.js',import.meta.url)))throw Error('Native Engine files are missing. Repair the native-engine component from the reviewed Launcher media.')
  if(operation==='execute'){
    info('Engine startup','Checking the selected application before starting governed execution.')
    const result=await runSetup(current,'check',{},undefined,AbortSignal.timeout(45000))
    if(!result.legacy && result.state!=='qualified'){
      diagnostics.record('application',result.state)
      info('Application needs attention',result.detail+'\n'+result.next)
      return
    }
    if(result.legacy)console.log('Legacy Node readiness must be verified from its native panel.')
    assertCurrentComponents(installation)
  }
  await engines.start(args,current)
}
const setup=applicationSetup({view:info,prompt:s=>screen?.prompt(s),record:s=>{if(screen)console.log(s)},owns:engines.owns,trace:state=>diagnostics.record('application',state)})
function leave(){exiting=true;void components('cancel');setup.interrupt();void maintain('cancel');terminal?.close();finish()}
const profileUI=profilePanel({profiles,view:info,prompt:message=>screen?screen.prompt(message):console.log(message),
  changed:current=>{preferences=current}})
function settings(){
  const configured=preferences.seconds==='indefinite'?'indefinite':preferences.seconds+' seconds'
  info('Operator settings','Configured review: '+configured+' | Presenter: '+preferences.presenter+
    '\nRunning review: '+(engines.status().reviewPolicy??'none confirmed')+
    '\ns 15, s 30, s 60, s indefinite — takes effect on next Engine start'+
    '\ns desktop, s terminal — presenter preference')
}
async function run(raw){
  if(exiting)return
  const line=raw.trim()
  const [command,arg,...rest]=line.split(/\s+/)
  const value=line.match(/^\S+\s+\S+\s+(.+)$/)?.[1]??''
  try {
    if(command!=='review' && !(command==='t' && ['ask','block'].includes(arg)))engines.policy()?.dismiss()
    if(command!=='a' || arg!=='confirm')profileUI.dismiss()
    if(command!=='c' || arg!=='confirm')components('dismiss',command==='c' && arg==='local' && ['trust','confirm'].includes(rest[0])?'keep-local':undefined)
    if(line==='0'){leave();return}
    if(!profileUI.active() && !maintenanceInput && command==='c' && (!arg || ['inventory','security','cancel'].includes(arg))){
      await components(arg);return
    }
    const readOnly=!profileUI.active() && !maintenanceInput && ['/help','?','version','logs','logs export','6'].includes(line)
    if(line==='m recovery' && !profileUI.active() && !maintenanceInput){
      try{assertCurrentComponents(installation)}catch{
        info('Recovery','This Launcher cannot read the current selection. Open the independently verified compatible recovery reader from the publisher’s reviewed media. Preserve the current selection, ownership records and recovery holds.')
        return
      }
    }
    if(!readOnly && !['cancel','back'].includes(line.toLowerCase()))assertCurrentComponents(installation)
    if(await setup.input(line))return
    if(command==='c' && !profileUI.active() && !maintenanceInput){
      const input=arg==='import'?await components(arg,value):await components(arg,rest[0],value.replace(/^\S+\s*/,''))
      if(input){maintenanceInput={...input,values:[]};if(screen)screen.prompt(input.prompts[0]);else console.log(input.prompts[0])}
      return
    }
    if(['cancel','back'].includes(line.toLowerCase())){
      const parent=line.toLowerCase()==='back'?backTarget:undefined
      backTarget=undefined
      profileUI.cancel();maintenanceInput=undefined;await components(line.toLowerCase());await maintain('cancel')
      screen?.prompt('Command');screen?.view('Recent events','')
      if(parent)await run(parent)
      return
    }
    if(maintenanceInput){
      const {prompts,values,submit}=maintenanceInput
      values.push(line)
      if(values.length<prompts.length){
        if(screen)screen.prompt(prompts[values.length])
        else console.log(prompts[values.length])
        return
      }
      maintenanceInput=undefined
      screen?.prompt('Command')
      await submit(values)
      return
    }
    if(await profileUI.input(line))return
    if(line==='/help' || line==='?'){help();return}
    if(command==='review'){
      if(!screen)throw Error('Review requires the interactive Launcher terminal')
      screen.view(engines.status().pending?.startsWith('policy ')?'Policy change | Y confirm • N cancel':'Operator review | Y approve • N deny',engines.review(),engines.status().pending);return
    }
    if(command==='s'){
      if(arg){const update=['desktop','terminal'].includes(arg)?{presenter:arg}:{seconds:arg==='indefinite'?arg:Number(arg)}
        preferences=profiles.save(update)}
      settings();return
    }
    if(command==='m'){
      diagnostics.record('maintenance','requested')
      if(['update','install'].includes(arg))
        throw Error('This installation uses component generations. Use c inventory, c prepare and c activate.')
      const input=await maintain(arg,rest[0],rest.slice(1).join(' '))
      if(input){
        maintenanceInput={...input,values:[]}
        if(screen)screen.prompt(input.prompts[0])
        else console.log(input.prompts[0])
      }
      return
    }
    if(command==='a'){await profileUI.open(arg,rest);return}
    if(command==='t' && ['policy','ask','block'].includes(arg)){
      const policy=engines.policy()
      if(!selectedNode || !policy)throw Error('Session policy unavailable. Select a Node and start its compatible owned governed Engine. Use t for static inspection.')
      const [id]=rest
      if(rest.length!==1 || (id!=='--all' && !selectedNode.spec.capabilities.includes(id)))throw Error('Select an exact capability from Tools.')
      if(arg==='policy'){
        const body=await policy.inspect(selectedNode,id)
        info('Session policy',body,[action('t ask '+id,id==='--all'?'Ask for group':'Ask'),action('t block '+id,id==='--all'?'Block group':'Block'),action('t','All tools')])
      }else{
        await policy.draft(selectedNode,id,arg==='ask'?'Ask':'Block')
        info('Session policy draft','Inspect the exact proposal in the independent presenter.',[action('review','Review'),action('t','All tools')])
      }
      return
    }
    if(command==='t' && arg==='inspect'){
      const [id,capability]=rest
      if(!id || rest.length>2)throw Error('Use t inspect EDITION [CAPABILITY]. Find installed editions in c inventory.')
      await toolsPanel(installedNode(id),capability,undefined,(title,body,choices)=>info(title,body,
        choices?.map(choice=>choice.command==='t' || choice.command.startsWith('t ')?{...choice,command:'t inspect '+id+choice.command.slice(1)}:choice)))
      return
    }
    if(command==='t'){await toolsPanel(selectedNode,arg,engines.status(),info);return}
    if(command==='n' && modular){
      if(arg)await selectNode(arg,true)
      else {
        const {nodes,empty}=nodeList()
        const choices=[...nodes.values()].map(node=>action('n '+node.id,node.id+' · '+trustLabel(node.domain)))
        if(managed)choices.push(action('c browse','Browse available Nodes'))
        info('Installed Nodes',[...nodes.values()].map(node=>node.id+' · '+trustLabel(node.domain)).join('\n')||empty,choices)
      }
      return
    }
    if(command==='7')throw Error('Use c browse with independently verified offline media to select a PNAP-admitted Node.')
    if(command==='logs' && arg==='export'){
      console.log('Private diagnostic export '+diagnostics.export())
      return
    }
    if(command==='logs'){info('Diagnostics',diagnostics.render());return}
    // Return to the event pane so ordinary command output appears in context.
    backTarget=undefined;screen?.view('Recent events','')
    if(command==='1'){
      if(arg && !['open','copy','probe'].includes(arg))throw Error('Client-owned execution retired. Use the independent Engine.')
      if(arg==='probe'){
        if(!preferences.profile)throw Error('Use a to choose an Area A profile first.')
        info('Provider readiness',(await inferenceReadiness(profiles.path(preferences.profile))).detail)
        return
      }
      let connection
      if(!engines.connection((cmd,argv)=>{connection=argv},Boolean(arg) || !screen)){
        console.log(modular?(selectedNode
          ?'Engine is stopped. Use 2 live to check the application, a to select a profile, then 5 execute.'
          :'No Node is selected. Use n to select an installed Node or c inventory to inspect components.')
          :'Independent Engine unavailable. Use 5 to inspect startup commands.')
        return
      }
      if(!connection)return
      if(!arg && screen){
        info('Connect',preferences.harness+' / '+preferences.profile+'\n'+
          (desktopTerminal()?'1 open — open the selected harness in a terminal\n':'')+
          '1 copy — copy the checked connection command\n1 probe — check the selected inference provider')
        return
      }
      const ready=await inferenceReadiness(connection[3])
      diagnostics.record('connection',ready.state)
      if(!['ready','unverified'].includes(ready.state))throw Error(ready.detail)
      console.log(ready.detail)
      assertCurrentComponents(installation)
      if(!engines.owns() || !engines.status().engine.endsWith(' ready'))
        throw Error('Engine session ended during the check. Start 5 execute and reconnect.')
      const argv=checkedConnection(connection,selectedNode)
      const commandLine=argv.map(value=>"'"+value.replaceAll("'","'\\''")+"'").join(' ')
      if(arg==='open')openClient(argv)
      else if(screen)screen.copy(commandLine)
      else console.log(commandLine)
    }else if(modular && selectedNode && (command==='2' || (command==='4' && !arg)) && (!arg || ['setup','start','live','check'].includes(arg))){
      const action=arg==='check'?'live':arg
      diagnostics.record('application','requested')
      if(!await setup.open(selectedNode,action)){
        await useOriginalPanel(original=>action==='live'?original.applicationAction('live',''):original.inspect())
        console.log('This Node edition provides its original inspection and repair controls. See its consumer guide for enrollment.')
      }
    }else if(command==='2' && arg){
      if(arg.startsWith('setup.'))throw Error('Enter 2 setup to review enrollment.')
      if(engines.owns() && arg!=='live')throw Error('Stop the owned Engine before changing its application')
      await useOriginalPanel(original=>{
        if(!original)throw Error('No qualification panel for this application selection')
        return original.applicationAction(arg,value)
      })
    }else if(['2','3','4'].includes(command)){
      if(modular && selectedNode && ['2','4'].includes(command))await useOriginalPanel(original=>original.inspect())
      else if(modular && selectedNode && command==='3')console.log('Primary:',selectedNode.spec.agent.identity,'|',selectedNode.primary.definition.display_name)
      else console.log('Select an officially admitted Node with n. Use c inventory for inspection.')
    }else if(command==='5'){
      if(arg)diagnostics.record('engine','requested')
      await installedEngine(arg,rest)
    }
    else if(command==='6'){diagnostics.record('engine','stopped');await engines.stop()}
    else if(command==='version')console.log(identity??heading)
    else console.log(navigation.join('\n'))
  }catch(e){setup.reset();console.error(e.diagnostic??e.code??e.message);if(screen && !profileUI.active())screen.view('Recent events','')}
}
try {
  if(process.stdin.isTTY && process.stdout.isTTY && process.env.TERM!=='dumb'){
    screen=createScreen({header:()=>heading,mainActions,status,pending:()=>engines.status().pending,handle:line=>busyTask=run(line),decide:key=>{if(!engines.key(key))console.log('No matching live review')},exit:leave,interrupt:()=>{setup.interrupt();void components('cancel');void maintain('cancel')}})
    process.stdin.once('end',leave)
  }
  for(const signal of ['SIGTERM','SIGHUP','SIGINT'])process.once(signal,leave)
  if(managed){
    const notice=securityNotice(installationPolicy())
    if(notice)console.log(notice+' See c security for refresh steps.')
  }
  if(modular)await selectNode()
  if(screen)await done
  else if(!exiting){
    console.log(heading,navigation.join('\n'))
    terminal=createInterface({input:process.stdin})
    for await(const line of terminal){await run(line);if(exiting)break}
  }
}finally{
  await busyTask
  screen?.restore()
  await engines.stop()
  terminal?.close()
}
