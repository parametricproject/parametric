import {qualify,staticIdentity} from './native-client.js'
export async function inspect(live=false){
  try {
    const result=live?await qualify():staticIdentity()
    console.log('GIMP',result.version,'|',result.profile,'|',live?'authenticated restricted peer, session '+result.session:'restricted plug-in files verified; live qualification pending')
  }catch(error){console.log('GIMP qualification unavailable:',error.code??error.message,'| enroll the reference AppImage and start its dedicated paired profile')}
}
export function applicationAction(action){
  if(action!=='live')throw Error('Use 2 live to qualify the active GIMP peer')
  return inspect(true)
}
