import test from 'node:test';import assert from 'node:assert/strict';
import {deviceHash,deviceRequest,deviceAuthorized} from '../src/device-auth.mjs';
import {handleArcadeLibrary,LIBRARY_ROUTE} from '../src/arcade-library.mjs';
const records=new Map(),secret='a'.repeat(64),id=await deviceHash(secret),token='arcdev1_'+secret,portal='https://jon-apps-index.vercel.app',arcade='https://to-shreds.github.io';
let version=0;const etags=new Map();const env={bucket:{put:async(k,v,options)=>{const c=options?.onlyIf;if(c?.get('If-None-Match')==='*'&&records.has(k))return null;if(c?.get('If-Match')&&c.get('If-Match')!=='"'+etags.get(k)+'"')return null;records.set(k,v);etags.set(k,String(++version));return {etag:etags.get(k)};},get:async k=>records.has(k)?Object.assign(new Response(records.get(k)),{etag:etags.get(k)}):null,list:async({prefix})=>({objects:[...records.keys()].filter(k=>!prefix||k.startsWith(prefix)).map(key=>({key})),truncated:false})}};
const response=(body,status=200)=>new Response(body,{status}),json=data=>response(JSON.stringify(data));
let approved={ok:true,aud:'arcade-device-v1',action:'device-approve',id,name:'Living Room TV',exp:Date.now()+30000};
const fetchImpl=async(url,options)=>{assert.equal(url,portal+'/api/device-verify');assert.equal(options.redirect,'error');assert.equal(options.method,'POST');return json(approved);};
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

test('revocation during claim cannot reactivate a device',async()=>{
 const proof='c'.repeat(64),device=await deviceHash(proof);approved={...approved,action:'device-approve',id:device,exp:Date.now()+30000};assert.equal((await call('device-approve',{ticket},portal)).status,200);
 const original=env.bucket.put;let once=true;env.bucket.put=async(k,v,o)=>{if(once&&JSON.parse(v).state==='active'){once=false;const current=JSON.parse(records.get(k));await original(k,JSON.stringify({...current,state:'revoked',expiresAt:Date.now()}),{onlyIf:new Headers({'If-Match':'"'+etags.get(k)+'"'})});}return original(k,v,o);};
 try{assert.equal((await call('device-claim',{secret:proof})).status,409);assert.equal(await deviceAuthorized(request('device-status',{},arcade,'Bearer arcdev1_'+proof),env),false);}finally{env.bucket.put=original;}
});
