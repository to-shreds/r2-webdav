// Central portal approval and revocable device-local authorization.
// No R2/WebDAV/portal password is returned to the device.
const ORIGIN='https://to-shreds.github.io',PORTAL='https://jon-apps-index.vercel.app';
const VERIFY=PORTAL+'/api/device-verify';
const PREFIX='__arcade_device_auth/v1/';
const HEX=/^[a-f0-9]{64}$/;
const DEVICE=/^arcdev1_([a-f0-9]{64})$/;
const APPROVAL_MS=5*60*1000,DEVICE_MS=365*86400000;
const ACTIONS=new Set(['device-approve','device-list','device-revoke','device-claim','device-status']);
const ADMIN=new Set(['device-approve','device-list','device-revoke']);
export const isDeviceAction=action=>ACTIONS.has(action);
const hex=bytes=>Array.from(bytes,v=>v.toString(16).padStart(2,'0')).join('');
export async function deviceHash(secret){return hex(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(secret))));}
async function boundedJson(value,max=4096){
 const reader=value.body?.getReader();if(!reader)throw Error('Missing body');
 const chunks=[];let total=0;try{while(true){const {done,value:chunk}=await reader.read();if(done)break;total+=chunk.length;if(total>max)throw Error('Body too large');chunks.push(chunk);}}finally{await reader.cancel().catch(()=>{});}
 const result=new Uint8Array(total);let offset=0;for(const chunk of chunks){result.set(chunk,offset);offset+=chunk.length;}
 return JSON.parse(new TextDecoder().decode(result));
}
function validRecord(r){return r?.v===1&&['pending','active','revoked'].includes(r.state)&&Number.isSafeInteger(r.createdAt)&&Number.isSafeInteger(r.expiresAt)&&typeof r.name==='string'&&r.name.length<=64;}
async function readRecord(o){
 if(!o||!('body' in o))return null;
 try{const r=await boundedJson(o,2048);return validRecord(r)&&typeof o.etag==='string'?{...r,etag:o.etag}:null;}catch{return null;}
}
async function getRecord(env,id){return readRecord(await env.bucket.get(PREFIX+id));}
async function putRecord(env,id,r,prior=null){const {etag,...body}=r;return await env.bucket.put(PREFIX+id,JSON.stringify(body),{onlyIf:new Headers(prior?{'If-Match':'"'+prior.etag+'"'}:{'If-None-Match':'*'}),httpMetadata:{contentType:'application/json'}});}
function nameFor(input){return typeof input==='string'&&input.trim()&&!/[\u0000-\u001f\u007f]/.test(input)?input.trim().slice(0,64):'Arcade device';}
async function verifyTicket(ticket,fetchImpl){
 if(typeof ticket!=='string'||ticket.length>2048||!/^[-_A-Za-z0-9]+\.[-_A-Za-z0-9]{43}$/.test(ticket))return {reason:'invalid-ticket'};
 let r;
 try{
  if(typeof AbortSignal.timeout!=='function')return {reason:'authority-timeout-unavailable'};
  // Manual is supported by this Worker's compatibility date and never forwards
  // a signed approval to a redirect destination. Reject every non-2xx below.
  r=await fetchImpl(VERIFY,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ticket}),redirect:'manual',signal:AbortSignal.timeout(8000)});
 }catch(error){return {reason:error?.name==='TimeoutError'||error?.name==='AbortError'?'authority-timeout':error?.name==='TypeError'?'authority-request-type-error':'authority-request-failed'};}
 if(!r.ok)return {reason:'authority-http-'+r.status};
 try{const data=await boundedJson(r,4096);return data?.ok===true&&data.aud==='arcade-device-v1'?{data}:{reason:'authority-invalid-response'};}catch{return {reason:'authority-invalid-json'};}
}
export async function deviceAuthorized(request,env){
 const m=/^Bearer (arcdev1_[a-f0-9]{64})$/i.exec(request.headers.get('Authorization')||'');
 if(!m)return false;
 const token=DEVICE.exec(m[1]);if(!token)return false;
 const r=await getRecord(env,await deviceHash(token[1]));
 return Boolean(r&&r.state==='active'&&r.expiresAt>Date.now());
}
async function claimDevice(secret,env,{response,json}){
 const id=await deviceHash(secret),object=await env.bucket.get(PREFIX+id);
 // Only an absent central record may fall back to the older pairing protocol.
 // A malformed, expired, or revoked central record must fail closed.
 if(!object)return null;
 const r=await readRecord(object);
 if(!r||r.state==='revoked')return response('Connection no longer authorized',403);
 if(r.expiresAt<=Date.now())return response('Connection expired',410);
 // Idempotent claim avoids losing authorization if the response was interrupted.
 // Same secret holder only. No master read token is read or returned.
 if(r.state==='pending'&&!await putRecord(env,id,{...r,state:'active',expiresAt:Date.now()+DEVICE_MS},r)){const current=await getRecord(env,id);if(!current||current.state!=='active'||current.expiresAt<=Date.now())return response('Connection no longer authorized',409);}
 return json({token:'arcdev1_'+secret,deviceId:id});
}
// Older installed clients poll pair-claim. They can receive the same scoped
// device token after a normal portal approval without an APK replacement.
export async function claimPortalPair(secret,env,{response,json}){
 if(!HEX.test(secret||''))return response('Invalid device proof',400);
 return claimDevice(secret,env,{response,json});
}
export async function deviceRequest(request,env,action,{response,json,fetchImpl=fetch}){
 if(request.method!=='POST')return response('Method not allowed',405,{Allow:'POST, OPTIONS'});
 const origin=request.headers.get('Origin');
 if(ADMIN.has(action)){
  if(origin&&origin!==PORTAL)return response('Not allowed',403);
  let body;try{body=await boundedJson(request);}catch{return response('Invalid device request',400);}
  const verified=await verifyTicket(body?.ticket,fetchImpl),data=verified.data;
  if(!data||data.action!==action||!Number.isSafeInteger(data.exp)||data.exp<=Date.now()||data.exp>Date.now()+60000)return response('Unauthorized',401,{'X-Arcade-Auth-Result':verified.reason||'invalid-ticket-claims'});
  if(action==='device-list'){
   const result=await env.bucket.list({prefix:PREFIX,limit:1000});
   if(result.truncated)return response('Device list too large',503);
   const devices=[];
   for(const o of result.objects){
    const id=o.key.slice(PREFIX.length);if(!HEX.test(id))continue;
    const r=await getRecord(env,id);if(r&&r.state!=='revoked'&&r.expiresAt>Date.now())devices.push({id,name:r.name,state:r.state,createdAt:r.createdAt,expiresAt:r.expiresAt});
   }
   return json({devices});
  }
  if(!HEX.test(data.id||''))return response('Invalid device ID',400);
  const existing=await getRecord(env,data.id);
  if(action==='device-revoke'){
   // Keep a tombstone so replayed approval cannot resurrect a revoked device.
   let record=existing;for(let i=0;i<4;i++){if(!record||record.state==='revoked')return json({revoked:true});if(await putRecord(env,data.id,{...record,state:'revoked',expiresAt:Date.now()},record))return json({revoked:true});record=await getRecord(env,data.id);}
   return response('Device changed; retry revocation',409);
  }
  if(existing)return existing.state==='pending'&&existing.expiresAt>Date.now()?json({approved:true}):response('Start a new device connection',409);
  if(!await putRecord(env,data.id,{v:1,state:'pending',name:nameFor(data.name),createdAt:Date.now(),expiresAt:Date.now()+APPROVAL_MS}))return response('Start a new device connection',409);
  return json({approved:true});
 }
 if(origin!==ORIGIN)return response('Not allowed',403);
 if(action==='device-status')return (await deviceAuthorized(request,env))?json({connected:true}):response('Device not authorized',401);
 let body;try{body=await boundedJson(request,1024);}catch{return response('Invalid device proof',400);}
 if(!HEX.test(body?.secret||''))return response('Invalid device proof',400);
 return await claimDevice(body.secret,env,{response,json})||response('Waiting for approval',404);
}
