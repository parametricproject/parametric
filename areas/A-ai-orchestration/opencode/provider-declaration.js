import {isDeepStrictEqual} from 'node:util'
// Translate only the operator-owned inference portion of an OpenCode config.
import {readFileSync,lstatSync,realpathSync} from 'node:fs'
import {dirname,resolve} from 'node:path'
function reject(reason) { throw Object.assign(Error(reason),{code:reason}) }
function keys(value, allowed) {
  if (!value || Object.getPrototypeOf(value)!==Object.prototype || Object.keys(value).some(k=>!allowed.includes(k))) reject('INFERENCE_DECLARATION_INVALID')
}
const name = value => typeof value==='string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$/.test(value) && !['constructor','prototype','__proto__'].includes(value)
export function readInference(path) {
  if (!path) reject('INFERENCE_DECLARATION_REQUIRED')
  path=resolve(path)
  const file=lstatSync(path,{throwIfNoEntry:false})
  if (!file?.isFile() || file.size>16384 || file.uid!==process.getuid() || (file.mode&0o022) || realpathSync(path)!==path)
    reject('Missing or unsafe inference.json; use an owner-controlled regular file')
  for(let dir=dirname(path);;dir=dirname(dir)){
    const st=lstatSync(dir)
    if (![0,process.getuid()].includes(st.uid) || ((st.mode&0o022) && !(st.uid===0 && st.mode&0o1000))) reject('Unsafe inference configuration directory')
    if(dir==='/') break
  }
  let input
  try { input=JSON.parse(readFileSync(path,'utf8')) } catch {reject('INFERENCE_DECLARATION_INVALID')}
  return validateInference(input)
}

export function validateInference(input) {
  keys(input,['model','provider'])
  if (typeof input.model!=='string') reject('INFERENCE_MODEL_REQUIRED')
  const [provider,model,...extra]=input.model.split('/')
  if (!name(provider)||!name(model)||extra.length) reject('INFERENCE_MODEL_INVALID')
  keys(input.provider,[provider])
  const p=input.provider[provider]
  keys(p,['name','npm','options','models'])
  if (p.npm!=='@ai-sdk/openai-compatible') reject('INFERENCE_PACKAGE_UNSUPPORTED')
  keys(p.options,['baseURL','apiKey'])
  if (typeof p.options.baseURL !== 'string') reject('INFERENCE_ENDPOINT_INVALID')
  let url
  try {url=new URL(p.options.baseURL)} catch {reject('INFERENCE_ENDPOINT_INVALID')}
  if (!(url.protocol==='https:' || (url.protocol==='http:' && ['127.0.0.1','localhost','[::1]'].includes(url.hostname))) ||
    url.username || url.password || url.search || url.hash || /[{}]/.test(p.options.baseURL)) reject('INFERENCE_ENDPOINT_INVALID')
  if (p.options.apiKey!==undefined && (typeof p.options.apiKey!=='string' || !/^\{env:[A-Z][A-Z0-9_]*_API_KEY\}$/.test(p.options.apiKey))) reject('USE_PROVIDER_API_KEY_REFERENCE')
  keys(p.models,[model])
  const m=p.models[model]
  keys(m,['id','name','limit','modalities'])
  for(const label of [p.name,m.name]) if(label!==undefined && !(typeof label==='string' && /^[\w .-]{1,96}$/.test(label))) reject('INFERENCE_NAME_INVALID')
  if(m.id!==undefined && !name(m.id)) reject('INFERENCE_ALIAS_INVALID')
  keys(m.limit,['context','output'])
  const {context,output}=m.limit
  if(!Number.isSafeInteger(context)||!Number.isSafeInteger(output)||output<1||context-output<4096)
    reject('INFERENCE_CONTEXT_INCOMPATIBLE: reserve at least 4096 input tokens after maximum output')
  keys(m.modalities,['input','output'])
  if (!['["text"]','["text","image"]'].includes(JSON.stringify(m.modalities.input)) || JSON.stringify(m.modalities.output)!=='["text"]') reject('INFERENCE_MODALITIES_INVALID')
  return input
}

// OpenCode 2.3 normalizes its input before reporting configuration sources.
export function expectedClientDocument(config) {
  const {provider,model,...protectedConfig}=structuredClone(config)
  const [providerID,alias]=model.split('/')
  const p=provider[providerID], m=p.models[alias]
  const identity={providerID,model:alias}
  protectedConfig.agents[config.default_agent].model=identity
  const settings={...p.options}
  if(settings.apiKey) settings.apiKey='***'
  return {...protectedConfig,model:identity,providers:{[providerID]:{
    ...(p.name && {name:p.name}),package:'aisdk:'+p.npm,settings,
    models:{[alias]:{...(m.name && {name:m.name}),...(m.id && {modelID:m.id}),capabilities:m.modalities,limit:m.limit}}}}}
}

// Optional llama.cpp metadata check. Send no credentials or inference input.
export async function checkLocalContext(declaration){
  const provider=Object.values(declaration.provider)[0]
  const url=new URL('/props',provider.options.baseURL)
  if(!['127.0.0.1','localhost','[::1]'].includes(url.hostname)) reject('Context inspection requires an explicitly selected loopback llama.cpp endpoint')
  const response=await fetch(url,{redirect:'error',signal:AbortSignal.timeout(3000)})
  if(!response.ok) reject('Inference endpoint unavailable or /props unsupported')
  let size=0
  const parts=[]
  for await(const chunk of response.body){
    size+=chunk.length
    if(size>65536) reject('Provider metadata exceeds 64 KiB')
    parts.push(chunk)
  }
  const actual=JSON.parse(Buffer.concat(parts).toString()).default_generation_settings?.n_ctx
  if(!Number.isSafeInteger(actual)) reject('Provider did not report per-slot n_ctx')
  if(Object.values(provider.models)[0].limit.context!==actual) reject('Inference context incompatible with reported per-slot n_ctx')
  return actual
}


export function checkClientSources(sources,allowed,config){
  if(!Array.isArray(sources)) reject('Protected effective OpenCode configuration invalid')
  const docs=sources.filter(s=>s.type==='document')
  if(docs.length!==1 || !isDeepStrictEqual(docs[0].info,expectedClientDocument(config)) ||
    sources.some(s=>s.type!=='document' && !(s.type==='directory' && allowed.has(s.path))))
    reject('Protected effective OpenCode configuration invalid')
}
