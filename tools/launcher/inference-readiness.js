import {readInference} from '../../areas/A-ai-orchestration/opencode/provider-declaration.js'

export async function inferenceReadiness(path,{request=fetch,env=process.env}={}){
  const declaration=readInference(path)
  const [provider,alias]=declaration.model.split('/')
  const {options,models}=declaration.provider[provider]
  const model=models[alias].id??alias
  const variable=options.apiKey?.slice(5,-1)
  if(variable && !env[variable])return {state:'authentication',detail:'Set the selected provider key in this terminal and try again.'}
  const endpoint=new URL(options.baseURL)
  endpoint.pathname=endpoint.pathname.replace(/\/+$/,'')+'/models'
  let response
  try{
    response=await request(endpoint,{
      redirect:'manual',signal:AbortSignal.timeout(5000),
      headers:variable?{Authorization:'Bearer '+env[variable]}:{},
    })
    if(response.status===401 || response.status===403)return {state:'authentication',detail:'Provider rejected authentication. Check the selected profile key.'}
    if([404,405,501].includes(response.status))return {state:'unverified',detail:'Provider does not expose a supported model list. Model availability is unverified.'}
    if(response.status>=300 && response.status<400)return {state:'endpoint',detail:'Provider redirected readiness. Configure the final provider endpoint.'}
    if(!response.ok)return {state:'endpoint',detail:'Provider returned HTTP '+response.status+'. Check its availability and the configured endpoint.'}
    const chunks=[]
    let size=0
    for await(const chunk of response.body){
      size+=chunk.length
      if(size>262144)return {state:'unverified',detail:'Provider model list exceeded the probe limit. Model availability is unverified.'}
      chunks.push(chunk)
    }
    let data
    try{data=JSON.parse(Buffer.concat(chunks)).data}catch{}
    if(!Array.isArray(data) || !data.every(item=>typeof item?.id==='string'))
      return {state:'unverified',detail:'Provider model list has an unsupported format. Model availability is unverified.'}
    return data.some(item=>item.id===model)
      ?{state:'ready',detail:'Provider reachable and selected model listed.'}
      :{state:'model',detail:'Selected model is absent from the provider list. Check the model ID in Area A.'}
  }catch(error){
    if(error.cause?.code==='ECONNREFUSED')return {state:'refused',detail:'Provider connection was refused. Start the inference service and check its endpoint.'}
    if(['TimeoutError','AbortError'].includes(error.name) || error.cause?.code==='UND_ERR_CONNECT_TIMEOUT')
      return {state:'timeout',detail:'Provider readiness timed out. Check the inference service and try again.'}
    return {state:'unreachable',detail:'Provider could not be reached within the probe. Check the endpoint and start your inference service if needed.'}
  }finally{
    if(response && !response.bodyUsed)await response.body?.cancel().catch(()=>{})
  }
}
