import {readdirSync} from 'node:fs'
import {join} from 'node:path'
import {inspectOfficial,officialAuthority,officialReader} from './official-admission.js'

export function installationPolicy(){
  try{
    const policy=officialReader().inspectPolicy()
    return policy.state==='unavailable' || officialAuthority(policy)?policy:{state:'unavailable',code:'ADMISSION_AUTHORITY'}
  }
  catch{return {state:'unavailable',code:'ADMISSION_UNAVAILABLE'}}
}

export function securityNotice(policy){
  if(policy.state==='expiring')return 'Security status expires within seven days ('+policy.expires_at+').'
  if(policy.state==='expired')return 'Security status expired at '+policy.expires_at+'.'
}

export function admissionTerm(status){
  if(status.disposition==='withdrawn')return 'Withdrawn'
  if(status.disposition==='unavailable')return 'Eligibility unavailable · '+status.code
  const term=status.validity
  if(term?.kind==='persistent' && status.validity_state==='persistent')return 'Admitted · persistent'
  if(term?.kind==='finite'){
    if(status.validity_state==='expired')return 'Ineligible · finite admission expired at '+term.expires_at
    if(status.validity_state==='expiring')return 'Admitted · finite admission expires within seven days at '+term.expires_at
    if(status.validity_state==='current')return 'Admitted · finite admission expires at '+term.expires_at
  }
}

function editionTerms(root,policy){
  try{
    const reader=officialReader()
    let entries
    try{entries=readdirSync(join(root,'nodes'),{withFileTypes:true})}
    catch(error){if(error.code==='ENOENT')return ['No installed editions.'];throw error}
    const editions=entries.filter(entry=>entry.isDirectory() && /^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/.test(entry.name))
      .map(entry=>entry.name).sort()
    return editions.length?editions.map(edition=>{
      const status=inspectOfficial(edition,reader)
      if(status.disposition!=='unavailable' && (status.revision!==policy.revision || status.sha256!==policy.sha256 ||
        status.authority?.root_sha256!==policy.authority.root_sha256))return edition+' · Snapshot changed. Reopen c security.'
      return edition+' · '+(admissionTerm(status)??'Eligibility unavailable')
    }):['No installed editions.']
  }catch{return ['Edition inspection unavailable. Inspect c inventory and m recovery.']}
}

export function securityPanel(view,policy,root){
  const verified=['current','expiring','expired'].includes(policy.state)
  const lines=verified?[
    policy.format===2?'Last authenticated snapshot · issued '+policy.issued_at:securityNotice(policy)??'Security status is current.',
    ...(officialAuthority(policy)?['Trust origin: official PNAP','Root SHA-256 '+policy.authority.root_sha256]:[]),
    'Issuer '+policy.issuer,'Scope '+policy.scope,'Revision '+policy.revision,
    'Status SHA-256 '+policy.sha256,
    ...(policy.format===2?[...editionTerms(root,policy),
      'Persistent eligibility has no scheduled expiry. This snapshot reflects reviews received by this installation.',
      'Offline installations cannot see undelivered withdrawals. Admission does not certify ongoing vulnerability clearance.',
      'Each operation remains subject to independent Engine authorization and operator approval.']:['Expires (UTC) '+policy.expires_at])
  ]:['Security status unavailable · '+(/^ADMISSION_[A-Z_]+$/.test(policy.code)?policy.code:'ADMISSION_UNAVAILABLE')]
  if(policy.code==='ADMISSION_TIME')lines.push('Verify the host UTC clock and the trusted time record before refreshing.')
  lines.push('If START HERE reports that the Platform is already installed, open ~/.local/bin/parametric-launcher for status and managed updates.',
    'Use c refresh with the official offline packet, its detached signature and an independently authenticated status SHA-256.',
    'If bootstrap cannot verify the existing installation, preserve it and inspect m recovery with the compatible reader.')
  view('Installation security',lines.join('\n'),[{label:'Refresh from packet',command:'c refresh'},
    {label:'Component inventory',command:'c inventory'},{label:'Local development trust',command:'c local'},{label:'Inspect recovery',command:'m recovery'}])
}

const refreshReasons=new Map([
  ['ADMISSION_SIGNATURE','The packet signature could not be verified. Obtain the signed packet and its independently authenticated pin again.'],
  ['ADMISSION_AUTHORITY','Official authority could not be verified for this installation and packet. Check the enrolled root and packet source.'],
  ['ADMISSION_EXPIRED','The evidence is expired or outside its validity period. Check UTC time and obtain a current signed packet.'],
  ['ADMISSION_STALE','The packet revision or reviewed selection is stale. Inspect c security and compare the published revision before another attempt.'],
  ['ADMISSION_BUSY','Installation ownership is busy. Let the owning operation finish. Use m recovery to inspect retained ownership.'],
  ['ADMISSION_FLOOR','The Engine refused the security floor check. Inspect current status and retain recovery evidence.'],
  ['ADMISSION_RECOVERY','Inspect m recovery with the compatible reader and preserve the installation.'],
  ['ADMISSION_PIN','Check the packet against the independently authenticated status digest.'],
  ['ADMISSION_TIME','Check the host UTC clock and trusted time record.'],
  ['ADMISSION_WITHDRAWN','Inspect c inventory and check c security for the current policy.'],
  ...['ADMISSION_INVALID','ADMISSION_REQUIREMENT'].map(code=>[code,'The packet did not pass Engine verification. Inspect c security.']),
  ['ADMISSION_UNAVAILABLE','The cause of the refusal could not be verified.']
])
const unknownRefresh='Security refresh outcome is indeterminate. Inspect c security and m recovery before another attempt.'
const exactKeys=(value,keys)=>value && typeof value==='object' && Object.keys(value).sort().join(',')===keys
const validHead=head=>exactKeys(head,'revision,sha256') && Number.isSafeInteger(head.revision) && head.revision>0 &&
  typeof head.sha256==='string' && /^[0-9a-f]{64}$/.test(head.sha256)
const describeHead=head=>'Revision '+head.revision+' · SHA-256 '+head.sha256

// Only the installed manager can supply these frames. Never interpolate its prose.
export function refreshDiagnostic(exit,stdout,stderr,pin){
  try{
    if(exit===0 && !stderr && Buffer.byteLength(stdout)<=1024){
      const head=JSON.parse(stdout)
      if(validHead(head) && head.sha256===pin)return 'Security refresh acknowledged. '+describeHead(head)
    }
    if(exit!==1 || stdout || Buffer.byteLength(stderr)>1024)return unknownRefresh
    const reply=JSON.parse(stderr)
    if(!exactKeys(reply,'code,effect,error,head') || typeof reply.error!=='string' || !refreshReasons.has(reply.code))return unknownRefresh
    const {head,effect,code}=reply
    if(code==='ADMISSION_UNAVAILABLE' && effect==='indeterminate')return unknownRefresh
    let observation
    if(effect==='indeterminate' && head===null)observation='The active security head is indeterminate.'
    if(effect==='unchanged' && (head===null || validHead(head)))observation='The Engine confirmed the security head was unchanged.'
    if(effect==='changed' && (head===null || validHead(head)))observation='The Engine observed a change to the active security head.'
    if(!observation || (code==='ADMISSION_BUSY' && effect!=='indeterminate'))return unknownRefresh
    const lines=['Security refresh refused.',refreshReasons.get(code),observation]
    if(head)lines.push(describeHead(head))
    else if(effect!=='indeterminate')lines.push('No established security head was observed.')
    lines.push('Inspect c security for the current status.')
    return lines.join('\n')
  }catch{return unknownRefresh}
}
