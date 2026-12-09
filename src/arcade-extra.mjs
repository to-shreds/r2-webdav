// Optional private GitHub ROM mirror and one-time TV setup. No write access to ROMs.
import {claimPortalPair} from './device-auth.mjs';
const ORIGIN='https://to-shreds.github.io';
const HEX=/^[a-f0-9]{64}$/;
const PAIR_PREFIX='__arcade_device_pairing/';
const PAIR_MS=5*60*1000;
const text=new TextEncoder();
async function boundedJson(request,max=1024){
 const reader=request.body?.getReader();if(!reader)throw Error('Missing body');
 const parts=[];let total=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>max)throw Error('Body too large');parts.push(value);}}
 finally{await reader.cancel().catch(()=>{});}
 const bytes=new Uint8Array(total);let pos=0;for(const part of parts){bytes.set(part,pos);pos+=part.length;}
 return JSON.parse(new TextDecoder().decode(bytes));
}
async function digest(value){return [...new Uint8Array(await crypto.subtle.digest('SHA-256',text.encode(value)))].map(x=>x.toString(16).padStart(2,'0')).join('');}
export async function pairRequest(request,env,action,{response,json,authenticated,configured=false}){
 if(request.method!=='POST'||request.headers.get('Origin')!==ORIGIN)return response('Not allowed',403);
 let data;try{data=await boundedJson(request);}catch{return response('Invalid pairing data',400);}
 if(action==='pair-approve'){
  if(!authenticated)return response('Unauthorized',401);
  if(!HEX.test(data?.challenge||''))return response('Invalid pairing challenge',400);
  // The record contains only an expiry and a hash, never the library key.
  await env.bucket.put(PAIR_PREFIX+data.challenge,JSON.stringify({expiresAt:Date.now()+PAIR_MS}),{httpMetadata:{contentType:'application/json'}});
  return json({approved:true});
 }
 if(!HEX.test(data?.secret||''))return response('Invalid pairing proof',400);
 const central=await claimPortalPair(data.secret,env,{response,json});
 if(central)return central;
 if(!configured)return response('Library access is not configured',503,{'X-Arcade-Auth-Result':'not-configured'});
 const key=PAIR_PREFIX+await digest(data.secret);
 const record=await env.bucket.get(key);
 if(!record||!('body' in record))return response('Waiting for phone approval',404);
 let grant;try{grant=await boundedJson(record,256);}catch{await env.bucket.delete(key);return response('Pairing expired',410);}
 if(!Number.isSafeInteger(grant?.expiresAt)||grant.expiresAt<=Date.now()||grant.expiresAt>Date.now()+PAIR_MS){
  await env.bucket.delete(key);return response('Pairing expired',410);
 }
 // Only a device holding the 256-bit preimage can claim the approval.
 // Delete before returning; simultaneous requests with the same secret belong
 // to that same device. The token is not written to the pairing record.
 await env.bucket.delete(key);
 return json({token:env.ARCADE_READ_TOKEN});
}
function mirrorConfig(env){
 const repo=String(env.ARCADE_GITHUB_REPO||''),ref=String(env.ARCADE_GITHUB_REF||''),token=env.ARCADE_GITHUB_TOKEN;
 if(!/^to-shreds\/[A-Za-z0-9_.-]{1,100}$/.test(repo)||!/^[a-f0-9]{40}$/.test(ref)||typeof token!=='string'||!token)return null;
 return {repo,ref,token};
}
function githubPath(path){
 return path.split('/').map(encodeURIComponent).join('/');
}
async function github(config,path,fetchImpl=fetch){
 const url=new URL('https://api.github.com/repos/'+config.repo+'/contents/'+githubPath(path));url.searchParams.set('ref',config.ref);
 // Do not follow redirects with the private repository credential. The caller
 // rejects non-2xx responses; manual works with the pinned Worker runtime.
 return fetchImpl(url.href,{headers:{Authorization:'Bearer '+config.token,Accept:'application/vnd.github.raw+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'Arcade-private-library'},redirect:'manual'});
}
export function validateMirrorManifest(data,allowedKey){
 if(data?.version!==1||!Array.isArray(data.files)||data.files.length>500)throw Error('Invalid mirror index');
 const keys=new Set(),paths=new Set();
 return data.files.map(item=>{
  if(!item||!allowedKey(item.key,'roms')||!allowedKey(item.path,'roms')||item.path.split('/').at(-1)!==item.key.split('/').at(-1)||!HEX.test(item.sha256||'')||!Number.isSafeInteger(item.size)||item.size<1||item.size>95*1024*1024||keys.has(item.key)||paths.has(item.path))throw Error('Invalid mirror record');
  keys.add(item.key);paths.add(item.path);
  return {key:item.key,path:item.path,size:item.size,sha256:item.sha256};
 });
}
async function manifest(config,allowedKey,fetchImpl){
 const res=await github(config,'ROMs/mirror.json',fetchImpl);if(!res.ok)throw Error('Mirror unavailable');
 return validateMirrorManifest(await boundedJson(res,512*1024),allowedKey);
}
export async function mirrorRequest(request,env,action,{response,json,allowedKey,fetchImpl=fetch}){
 const config=mirrorConfig(env);
 if(!config)return action==='mirror-list'?json({version:1,configured:false,objects:[]}):response('Mirror unavailable',404);
 try{
  const list=await manifest(config,allowedKey,fetchImpl);
  if(action==='mirror-list')return json({version:1,configured:true,objects:list.map(item=>({key:item.key,size:item.size,sha256:item.sha256,etag:item.sha256,version:'github-'+config.ref,source:'github-private'}))});
  const u=new URL(request.url),key=u.searchParams.get('key'),version=u.searchParams.get('version'),etag=request.headers.get('If-Match');
  const item=list.find(x=>x.key===key&&etag==='"'+x.sha256+'"');
  if(!item||version!=='github-'+config.ref)return response('Refresh mirror list before downloading',412);
  const res=await github(config,item.path,fetchImpl);if(!res.ok||!res.body)return response('Mirror file unavailable',502);
  const declared=res.headers.get('Content-Length');
  if(declared!==null&&!res.headers.get('Content-Encoding')&&Number(declared)!==item.size){await res.body.cancel();return response('Mirror file size mismatch',502);}
  // Client verifies exact length and SHA-256 before play or caching. Never
  // silently redirect to an arbitrary asset or expose GitHub credentials.
  return response(res.body,200,{'Content-Type':'application/octet-stream','Content-Length':String(item.size),'ETag':etag,'X-Arcade-Source':'github'});
 }catch{return response('Private GitHub mirror unavailable',502);}
}
