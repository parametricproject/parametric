import {declaration,harnesses} from './profiles.js'
import {requireStopped,whileStopped} from './setup-runner.js'

const fields=[
  'OpenAI-compatible provider ID (choose a local label, e.g. llama-local)',
  'API base URL including /v1 (the server endpoint)',
  'Model identifier (local model key for this profile)',
  'Server model alias (the ID advertised by the server; Enter for same)',
  'Actual context capacity (per-slot tokens configured on the server)',
  'Maximum output tokens (leave at least 4096 input tokens)',
  'Input (text/vision; select vision for image input)',
  'Authentication variable NAME ending in _API_KEY or - (enter only its name)'
]
function values(config){
  const [provider,model]=config.model.split('/')
  const service=config.provider[provider], spec=service.models[model]
  return [provider,service.options.baseURL,model,spec.id??model,String(spec.limit.context),String(spec.limit.output),
    spec.modalities.input.includes('image')?'vision':'text',service.options.apiKey?.slice(5,-1)??'-']
}
export function profilePanel({profiles,view,prompt,changed}){
  function mutate(action){requireStopped();return whileStopped(action)}
  let form,confirmation
  function show(name){
    const preferences=profiles.settings()
    changed(preferences)
    if(name){
      const snapshot=profiles.inspect(name)
      const [provider,endpoint,model,alias,context,output,input]=values(snapshot.declaration)
      view('Profile '+name,[provider+' / '+model,endpoint,'Server model '+alias+' | '+context+' context / '+output+' output | '+input,
        'a use HARNESS '+name+' — select client and profile','a edit '+name+' — change inference settings','a delete '+name+' — review deletion'].join('\n'),
        [...['opencode','goose'].map(h=>({label:'Select for '+h,command:'a use '+h+' '+name})),
          {label:'Edit',command:'a edit '+name},{label:'Delete',command:'a delete '+name},{label:'Profiles',command:'a'}])
      return
    }
    const found=harnesses().map(h=>h.id+' — '+(h.executable??h.issue))
    const names=profiles.names().sort()
    view('Area A',[...found,'Selected: '+preferences.harness+' / '+(preferences.profile??'none'),
      'Profiles: '+(names.join(', ')||'none'),'a new — guided setup','a show NAME — profile details',
      'a use HARNESS NAME — select a saved profile','a import HARNESS NAME /absolute/provider.json — import a restricted declaration',
      'a edit NAME — revise settings','a delete NAME — review deletion'].join('\n'),
      [...names.map(name=>({label:name,command:'a show '+name})),{label:'New profile',command:'a new'}])
  }
  function next(){
    const index=form.answers.length
    const value=form.defaults?.[index]
    prompt(form.questions[index]+(value===undefined?'':' ['+value+'; Enter to keep]'))
  }
  async function input(value){
    if(!form)return false
    form.answers.push(value || form.defaults?.[form.answers.length] || '')
    if(form.answers.length<form.questions.length){next();return true}
    const complete=form
    form=undefined
    prompt('Command')
    if(complete.name){
      const updated=declaration(complete.answers)
      // Retain optional display labels from a validated imported declaration.
      const oldProvider=Object.values(complete.original.provider)[0], newProvider=Object.values(updated.provider)[0]
      if(oldProvider.name)newProvider.name=oldProvider.name
      const oldModel=Object.values(oldProvider.models)[0]
      if(oldModel.name)Object.values(newProvider.models)[0].name=oldModel.name
      await mutate(()=>profiles.edit(complete.name,complete.revision,updated))
    }else{
      const [harness,name,...settings]=complete.answers
      await mutate(()=>profiles.add(name,declaration(settings),harness))
    }
    show()
    return true
  }
  async function open(arg,args){
    const reviewed=confirmation
    confirmation=undefined
    const [name]=args
    if(['edit','show','delete','confirm'].includes(arg) && args.length!==1)throw Error('Use a '+arg+' NAME.')
    if(arg==='show'){show(name);return}
    if(arg==='new' || arg==='edit'){
      if(arg==='new')form={questions:['Harness (opencode/goose)','New profile name (a memorable name for these settings)',...fields],answers:[]}
      else {
        const snapshot=profiles.inspect(name)
        form={name,revision:snapshot.revision,original:snapshot.declaration,defaults:values(snapshot.declaration),questions:fields,answers:[]}
      }
      next();return
    }
    if(arg==='delete'){
      const selected=profiles.settings().profile===name
      confirmation={name,selected,revision:profiles.inspect(name).revision}
      view('Delete profile','Delete the Launcher profile '+name+'? '+(selected?'The selected profile will be cleared. Choose another before connecting. ':'')+
        'External client settings and credentials are kept. Enter a confirm '+name+' or back.',
        [{label:'Confirm deletion of '+name,command:'a confirm '+name},{label:'Cancel',command:'a'}])
      return
    }
    if(arg==='confirm'){
      if(!reviewed || name!==reviewed.name)throw Error('Review this deletion again with a delete NAME.')
      await mutate(()=>{
        if((profiles.settings().profile===name)!==reviewed.selected)throw Error('Profile selection changed. Review the deletion again.')
        profiles.remove(name,reviewed.revision)
      })
    }else if(arg==='use'){
      if(args.length!==2)throw Error('Use a use HARNESS NAME.')
      await mutate(()=>profiles.select(args[1],args[0]))
    }else if(arg==='import'){
      const [harness,name,...source]=args
      await mutate(()=>profiles.import(name,source.join(' '),harness))
    }else if(arg)throw Error('Use a to list profile commands.')
    show()
  }
  return {open,input,active:()=>Boolean(form),cancel(){form=undefined;confirmation=undefined},dismiss(){confirmation=undefined}}
}
