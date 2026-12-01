import {requireStopped,runSetup} from './setup-runner.js'

export function applicationSetup({view,prompt,record,trace=()=>{},owns,invoke=runSetup,stopped=requireStopped}){
  let form,controller
  function reset(){form=undefined;prompt('Command')}
  function interrupt(){controller?.abort()}
  async function call(node,action,values={},expected){
    controller=new AbortController()
    const progress={inspect:'Inspecting prerequisites and enrollment',plan:'Checking the selected inputs',
      enroll:'Enrolling the reviewed integration',start:'Requesting application start',check:'Checking live native identity'}[action]
    view('Application · '+node.id,progress+'…   Esc cancels')
    const begin=Date.now()
    const tick=setInterval(()=>view('Application · '+node.id,progress+'… '+Math.floor((Date.now()-begin)/1000)+'s   Esc cancels'),5000)
    try{
      const result=await invoke(node,action,values,expected,controller.signal)
      if(!result.legacy)trace(result.state)
      if(!result.legacy)record(node.id+' · '+result.state+' | '+result.detail+'\n'+result.next)
      return result
    }finally{clearInterval(tick);controller=undefined}
  }
  function display(node,result){
    const choices=[]
    if(!owns() && result.canEnroll)choices.push('2 setup — configure enrollment')
    if(!owns() && result.canStart)choices.push('2 start — start selected application')
    choices.push('2 live — Check again')
    if(result.state==='qualified')choices.push('3 Primary   a Area A profile   5 Engine   1 Connect')
    if(owns())choices.push('6 stops the owned Engine before setup')
    view('Application · '+node.id,[result.state+' | '+result.detail,result.next,...choices].join('\n'),[
      ...(!owns() && result.canEnroll?[{label:'Configure enrollment',command:'2 setup'}]:[]),
      ...(!owns() && result.canStart?[{label:'Review startup',command:'2 start'}]:[]),
      {label:'Check application',command:'2 live'}
    ])
  }
  function field(){
    const item=form.fields[form.index]
    const value=form.values[item.id]??item.value
    view('Application setup · '+form.node.id,item.label+(value?'\nEnter keeps '+value:'')+'\nBack or Cancel')
    prompt(item.label)
  }
  async function review(){
    const {node,kind,values,inspection}=form
    const report=kind==='enroll'?await call(node,'plan',values):inspection
    if(kind==='enroll' && (report.state!=='configured' || !report.canEnroll)){
      reset();display(node,report);return
    }
    form.review=report
    const lines=Object.entries(values).map(([key,value])=>form.fields.find(f=>f.id===key).label+' — '+value)
    view('Review application '+(kind==='start'?'launch':'enrollment'),
      [...lines,report.detail,report.next,'Type '+kind+' to continue, Back to edit, or Cancel.'].join('\n'))
    prompt('Confirm '+kind)
  }
  async function open(node,command){
    reset()
    if(['setup','start'].includes(command)){
      if(owns())throw Error('Stop the owned Engine with 6 before changing application setup.')
      stopped()
    }
    const report=await call(node,command==='live'?'check':'inspect')
    if(report.legacy)return false
    if((command==='setup' && report.canEnroll) || (command==='start' && report.canStart)){
      form={node,kind:command==='start'?'start':'enroll',inspection:report,fields:report.fields??[],values:{},index:0}
      if(form.fields.length)field();else await review()
    }else display(node,report)
    return true
  }
  async function input(line){
    if(!form)return false
    if(line.toLowerCase()==='cancel'){
      reset();view('Application setup','Cancelled before confirmation. Use 2 to inspect the application.');return true
    }
    if(line.toLowerCase()==='back'){
      if(form.index===0){const {node,inspection}=form;reset();display(node,inspection)}
      else{form.review=undefined;form.index--;field()}
      return true
    }
    if(form.review){
      if(line!==form.kind){prompt('Type '+form.kind+', Back or Cancel');return true}
      const {node,kind,values,review:expected}=form
      reset()
      if(owns())throw Error('Stop the Engine and review setup again.')
      const report=await call(node,kind,values,expected)
      display(node,report)
    }else{
      const item=form.fields[form.index]
      const value=line || form.values[item.id] || item.value
      if(!value || value.length>4096 || /[\p{Cc}\p{Cf}\u2028\u2029]/u.test(value)){
        prompt('Enter '+item.label+' or Cancel');return true
      }
      form.values[item.id]=value
      if(++form.index<form.fields.length)field();else await review()
    }
    return true
  }
  return {open,input,reset,interrupt}
}
