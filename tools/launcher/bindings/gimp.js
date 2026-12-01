import {readFileSync} from 'node:fs'
import {join} from 'node:path'
import {fileURLToPath,pathToFileURL} from 'node:url'
import {createSecureContext} from 'node:tls'
import {applicationIssue,blocked,command,entry,executable,helper,safePath,setupPythonAvailable,sha,startNative} from './files.js'

const reference='cf1e7f089c58bd5e923f7e3d5a60982a9b5c454a7ea9a8f9d781d4553f12f284'
const targetLabel='Executable GIMP 3.2.2 x86-64 AppImage'
export async function bind(node,panel,check){
  const app=node.application.root
  check?.(join(app,'native-client.js'))
  const {root,staticIdentity,qualify}=await import(pathToFileURL(join(app,'native-client.js')))
  const profile=join(root(),'profile')
  const fresh=()=>({state:'selected',detail:'GIMP integration has no enrollment.',next:'Choose the reference AppImage. The Node creates its dedicated profile at '+profile,
    fields:[{id:'target',label:targetLabel}],canEnroll:true})
  async function inspect(){
    if(!safePath(root()))return blocked('Unsafe GIMP enrollment directory.','Inspect the XDG data directory ownership and permissions.')
    if(!entry(root())){
      if(!setupPythonAvailable())return blocked('Python 3.11 or later is missing from the trusted PATH.','Install Python 3.11+ for the GIMP enrollment helper, then use 2.')
      if(!command('openssl'))return blocked('OpenSSL is missing from the trusted PATH.','Install the openssl executable for GIMP pairing, then use 2.')
      return fresh()
    }
    try{
      const id=staticIdentity(),target=executable(id.application)
      if(!target || await sha(target)!==reference)throw Error()
      for(const role of ['server','client']){
        const [key,cert]=['key','pem'].map(ext=>{
          const file=join(root(),'peers',role+'.'+ext),st=entry(file)
          if(!safePath(file) || !st?.isFile() || st.uid!==process.getuid() || st.mode&0o077 || st.size>16384)throw Error()
          return readFileSync(file)
        })
        createSecureContext({key,cert})
      }
      return {state:'enrolled',detail:'GIMP 3.2.2 · existing dedicated profile '+profile,
        next:'Use 2 live for the running profile, or 2 start to open a new instance.',canStart:true}
    }catch{return blocked('Existing GIMP enrollment is incomplete or its identity differs.','Inspect the selected AppImage, profile and paired files. Preserve them for targeted repair.')}
  }
  return {async applicationAction(action,values){
    const status=await inspect()
    if(action==='setup.inspect' || status.state==='blocked')return status
    if(action==='setup.check'){
      if(status.state!=='enrolled')return status
      try{
        check?.(join(app,'native-client.js'))
        const live=await qualify()
        return {state:'qualified',detail:'Authenticated GIMP '+live.version+' · '+profile,next:'Native generation '+live.session}
      }catch(error){
        if(error.message==='Active GIMP session identity mismatch')return blocked('The running GIMP peer differs from the enrolled profile.',
          'Inspect the running profile and restricted plug-in. Return to the enrolled instance, then choose 2 live — Check again.')
        return {...status,next:'Open the enrolled GIMP profile with 2 start, wait for plug-ins to load, then choose 2 live — Check again.'}
      }
    }
    if(action==='setup.start' && status.canStart){
      if(!process.env.DISPLAY && !process.env.WAYLAND_DISPLAY)return {...status,next:'Start the enrolled profile from a graphical login, then use 2 live here.'}
      check?.(fileURLToPath(import.meta.url),'launch')
      const started=await startNative(staticIdentity().application,['--new-instance'],{...process.env,GIMP3_DIRECTORY:profile})
      return {...status,next:started?'Application start requested. Wait for GIMP, then use 2 live — Check again.':'Application start failed. Check desktop access and the executable, then use 2 live.'}
    }
    if(!['setup.plan','setup.enroll'].includes(action) || !status.canEnroll)return status
    const issue=applicationIssue(values.target??'')
    if(issue)return blocked('Unsupported GIMP executable.',issue)
    const target=executable(values.target??'')
    if(!target || await sha(target)!==reference)return blocked('Unsupported GIMP executable.','SHA-256 differs from the reviewed product. Use 2 setup and select the checksum-verified GIMP 3.2.2 x86-64 AppImage. This edition cannot enroll 3.2.8.')
    if(action==='setup.plan')return {state:'configured',canEnroll:true,detail:'Enroll '+target+'\nCreate dedicated GIMP profile '+profile,
      next:'Generate a new private TLS client/server pair and install the restricted plug-in. Your other profiles keep their settings.'}
    check?.(fileURLToPath(import.meta.url),'enroll')
    if(!helper(command('python3'),['-I','-B',join(app,'native/enroll.py'),target]))return blocked('The GIMP enrollment helper did not complete.','Inspect with 2 before continuing. Check private data-directory access, free space, Python and OpenSSL.')
    return inspect()
  }}
}
