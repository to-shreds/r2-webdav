import test from 'node:test';import assert from 'node:assert/strict';
import {deviceHash,deviceRequest,deviceAuthorized} from '../src/device-auth.mjs';
import {handleArcadeLibrary,LIBRARY_ROUTE} from '../src/arcade-library.mjs';
const records=new Map(),secret='a'.repeat(64),id=await deviceHash(secret),token='arcdev1_'+secret,portal='https://jon-apps-index.vercel.app',arcade='https://to-shreds.github.io';
let version=0;const etags=new Map();const env={bucket:{put:async(k,v,options)=>{const c=options?.onlyIf;if(c?.get('If-None-Match')==='*'&&records.has(k))return null;if(c?.get('If-Match')&&c.get('If-Match')!=='"'+etags.get(k)+'"')return null;records.set(k,v);etags.set(k,String(++version));return {etag:etags.get(k)};},get:async k=>records.has(k)?Object.assign(new Response(records.get(k)),{etag:etags.get(k)}):null,list:async({prefix})=>({objects:[...records.keys()].filter(k=>!prefix||k.startsWith(prefix)).map(key=>({key})),truncated:false})}};
const response=(body,status=200,headers={})=>new Response(body,{status,headers}),json=data=>response(JSON.stringify(data));
let approved={ok:true,aud:'arcade-device-v1',action:'device-approve',id,name:'Living Room TV',exp:Date.now()+30000};
const fetchImpl=async(url,options)=>{assert.equal(url,portal+'/api/device-verify');assert.equal(options.redirect,'manual');assert.equal(options.method,'POST');return json(approved);};
const request=(action,body,origin=arcade,auth)=>new Request('https://example.workers.dev'+LIBRARY_ROUTE+action,{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',...(auth?{Authorization:auth}:{})},body:JSON.stringify(body)});
const call=(action,body,origin,auth)=>deviceRequest(request(action,body,origin,auth),env,action,{response,json,fetchImpl});
const ticket='a'.repeat(50)+'.'+'b'.repeat(43);
test('portal approval, claim, read-only device auth and revocation without master key',async()=>{
 assert.equal((await call('device-claim',{secret})).status,404);
 assert.equal((await call('device-approve',{ticket},arcade)).status,403);
 assert.equal((await call('device-approve',{ticket:'invalid'},portal)).status,401);
 assert.equal((await call('device-approve',{ticket},portal)).status,200);
 assert.equal((await call('device-claim',{secret:'b'.repeat(64)})).status,404);
 assert.deepEqual(await(await call('device-claim',{secret})).json(),{token,deviceId:id});
 assert.deepEqual(await(await call('device-claim',{secret})).json(),{token,deviceId:id});
 assert.equal(await deviceAuthorized(request('device-status',{},arcade,'Bearer '+token),env),true);
 assert.ok(![...records.values()].some(s=>s.includes(secret)||s.includes(token)));
 const list=new Request('https://example.workers.dev'+LIBRARY_ROUTE+'list?collection=roms',{headers:{Authorization:'Bearer '+token,Origin:arcade}});
 assert.equal((await handleArcadeLibrary(list,env)).status,200);
 approved={...approved,action:'device-list'};const d=await(await call('device-list',{ticket},portal)).json();assert.equal(d.devices[0].name,'Living Room TV');assert.ok(!JSON.stringify(d).includes(token));
 approved={...approved,action:'device-revoke'};assert.equal((await call('device-revoke',{ticket},portal)).status,200);assert.equal(await deviceAuthorized(request('device-status',{},arcade,'Bearer '+token),env),false);
 assert.equal((await handleArcadeLibrary(list,env)).status,401);
 approved={...approved,action:'device-approve'};assert.equal((await call('device-approve',{ticket},portal)).status,409);
});
test('signed action and expiration enforced',async()=>{
 approved={...approved,action:'device-list'};assert.equal((await call('device-approve',{ticket},portal)).status,401);
 approved={...approved,action:'device-approve',exp:Date.now()-1};assert.equal((await call('device-approve',{ticket},portal)).status,401);
 assert.equal((await call('device-claim',{secret:'short'})).status,400);
 assert.equal((await call('device-claim',{secret},'https://other.example')).status,403);
});

test('authority failures expose bounded reasons without ticket or response contents',async()=>{
 const scenarios=[
  [async()=>new Response('private upstream detail',{status:403}),'authority-http-403'],
  [async()=>{throw new TypeError('private network detail');},'authority-request-type-error'],
  [async()=>{throw new DOMException('private timeout detail','TimeoutError');},'authority-timeout'],
  [async()=>new Response('private non-JSON body'),'authority-invalid-json'],
  [async()=>new Response(JSON.stringify({ok:true,aud:'different'})),'authority-invalid-response']
 ];
 for(const [upstream,reason] of scenarios){
  const r=await deviceRequest(request('device-list',{ticket},portal),env,'device-list',{response,json,fetchImpl:upstream});
  assert.equal(r.status,401);assert.equal(r.headers.get('X-Arcade-Auth-Result'),reason);assert.equal(await r.text(),'Unauthorized');
  assert.ok(!JSON.stringify([...r.headers]).includes(ticket));assert.ok(!JSON.stringify([...r.headers]).includes('private'));
 }
 const invalid=await deviceRequest(request('device-list',{ticket:'bad'},portal),env,'device-list',{response,json,fetchImpl:()=>{throw Error('must not fetch');}});
 assert.equal(invalid.headers.get('X-Arcade-Auth-Result'),'invalid-ticket');
});

test('authority redirects never authorize or forward the signed ticket',async()=>{
 for(const status of [301,302,303,307,308]){
  let calls=0;const upstream=async(url,options)=>{
   calls++;assert.equal(url,portal+'/api/device-verify');assert.equal(options.redirect,'manual');
   return new Response(JSON.stringify({ok:true,aud:'arcade-device-v1',action:'device-list',exp:Date.now()+30000}),{status,headers:{Location:'https://untrusted.example/collect'}});
  };
  const r=await deviceRequest(request('device-list',{ticket},portal),env,'device-list',{response,json,fetchImpl:upstream});
  assert.equal(r.status,401);assert.equal(r.headers.get('X-Arcade-Auth-Result'),'authority-http-'+status);assert.equal(calls,1);
 }
});

test('revocation during claim cannot reactivate a device',async()=>{
 const proof='c'.repeat(64),device=await deviceHash(proof);approved={...approved,action:'device-approve',id:device,exp:Date.now()+30000};assert.equal((await call('device-approve',{ticket},portal)).status,200);
 const original=env.bucket.put;let once=true;env.bucket.put=async(k,v,o)=>{if(once&&JSON.parse(v).state==='active'){once=false;const current=JSON.parse(records.get(k));await original(k,JSON.stringify({...current,state:'revoked',expiresAt:Date.now()}),{onlyIf:new Headers({'If-Match':'"'+etags.get(k)+'"'})});}return original(k,v,o);};
 try{assert.equal((await call('device-claim',{secret:proof})).status,409);assert.equal(await deviceAuthorized(request('device-status',{},arcade,'Bearer arcdev1_'+proof),env),false);}finally{env.bucket.put=original;}
});

test('old TV pairing claims a portal-approved scoped credential and preserves revocation',async()=>{
 const proof='d'.repeat(64),device=await deviceHash(proof),legacyKey='__arcade_device_pairing/'+device;
 approved={...approved,action:'device-approve',id:device,exp:Date.now()+30000};
 assert.equal((await call('device-approve',{ticket},portal)).status,200);
 const legacy=()=>handleArcadeLibrary(request('pair-claim',{secret:proof}),env);
 const first=await legacy();assert.equal(first.status,200);
 assert.deepEqual(await first.json(),{token:'arcdev1_'+proof,deviceId:device});
 assert.deepEqual(await(await legacy()).json(),{token:'arcdev1_'+proof,deviceId:device});
 const read=new Request('https://example.workers.dev'+LIBRARY_ROUTE+'list?collection=roms',{headers:{Authorization:'Bearer arcdev1_'+proof,Origin:arcade}});
 assert.equal((await handleArcadeLibrary(read,env)).status,200);
 approved={...approved,action:'device-revoke'};assert.equal((await call('device-revoke',{ticket},portal)).status,200);
 records.set(legacyKey,JSON.stringify({expiresAt:Date.now()+30000}));
 assert.equal((await legacy()).status,403);assert.ok(records.has(legacyKey));
 assert.equal((await handleArcadeLibrary(read,env)).status,401);
 assert.equal((await handleArcadeLibrary(request('pair-claim',{secret:proof},'https://evil.example'),env)).status,403);
});

test('old TV claim cannot fall through from expired or malformed central authorization',async()=>{
 for(const [proof,value,status] of [
  ['e'.repeat(64),JSON.stringify({v:1,state:'pending',name:'Expired',createdAt:Date.now()-600000,expiresAt:Date.now()-1}),410],
  ['f'.repeat(64),'invalid',403]
 ]){
  const device=await deviceHash(proof),key='__arcade_device_auth/v1/'+device,legacyKey='__arcade_device_pairing/'+device;
  await env.bucket.put(key,value,{});records.set(legacyKey,JSON.stringify({expiresAt:Date.now()+30000}));
  assert.equal((await handleArcadeLibrary(request('pair-claim',{secret:proof}),env)).status,status);assert.ok(records.has(legacyKey));
 }
});
