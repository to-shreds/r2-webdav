import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {handleArcadeLibrary,allowedKey,LIBRARY_ROUTE} from '../src/arcade-library.mjs';
import {mirrorRequest,validateMirrorManifest} from '../src/arcade-extra.mjs';
const token='test-private-read-only',origin='https://to-shreds.github.io',proof='a'.repeat(64);
const hash=x=>createHash('sha256').update(x).digest('hex');
const records=new Map();
const env={ARCADE_READ_TOKEN:token,USERNAME:'dav',PASSWORD:'dav-secret',bucket:{
 put:async(k,v)=>records.set(k,v),get:async k=>records.has(k)?new Response(records.get(k)):null,delete:async k=>records.delete(k)
}};
function post(action,data,auth=false,o=origin){return new Request('https://example.workers.dev'+LIBRARY_ROUTE+action,{method:'POST',headers:{Origin:o,'Content-Type':'application/json',...(auth?{Authorization:'Bearer '+token}:{})},body:JSON.stringify(data)});}
test('TV pairing requires an authenticated approval and exact high entropy proof',async()=>{
 const claim=()=>handleArcadeLibrary(post('pair-claim',{secret:proof}),env);
 const challenge=hash(proof);
 assert.equal((await claim()).status,404);
 assert.equal((await handleArcadeLibrary(post('pair-approve',{challenge}),env)).status,401);
 assert.equal((await handleArcadeLibrary(post('pair-approve',{challenge},true,'https://evil.example'),env)).status,403);
 assert.equal((await handleArcadeLibrary(post('pair-approve',{challenge},true),env)).status,200);
 assert.equal(records.size,1);assert.ok(![...records.values()][0].includes(token));
 assert.equal((await handleArcadeLibrary(post('pair-claim',{secret:'b'.repeat(64)}),env)).status,404);
 assert.deepEqual(await (await claim()).json(),{token});assert.equal(records.size,0);assert.equal((await claim()).status,404);
});
test('expired, malformed and oversized pair proofs fail closed',async()=>{
 const key='__arcade_device_pairing/'+hash(proof);records.set(key,JSON.stringify({expiresAt:Date.now()-100}));
 assert.equal((await handleArcadeLibrary(post('pair-claim',{secret:proof}),env)).status,410);
 assert.equal((await handleArcadeLibrary(post('pair-claim',{secret:'short'}),env)).status,400);
 assert.equal((await handleArcadeLibrary(post('pair-approve',{challenge:hash(proof),filler:'a'.repeat(2000)},true),env)).status,400);
 assert.equal((await handleArcadeLibrary(post('file',{key:'ROMS/N64/x.z64'},true),env)).status,405);
});
const bytes=new Uint8Array([1,2,3,4]),item={key:'ROMS/N64/Owned Game.z64',path:'ROMs/N64/Owned Game.z64',size:4,sha256:hash(bytes)};
const mirrorEnv={...env,ARCADE_GITHUB_REPO:'to-shreds/private-roms',ARCADE_GITHUB_REF:'b'.repeat(40),ARCADE_GITHUB_TOKEN:'github-private-token'};
const response=(body,status=200,headers={})=>new Response(body,{status,headers});
const json=x=>response(JSON.stringify(x),200,{'Content-Type':'application/json'});
function req(action,key=item.key,version='github-'+'b'.repeat(40)){const url=new URL('https://example.workers.dev'+LIBRARY_ROUTE+action);url.searchParams.set('key',key);url.searchParams.set('version',version);return new Request(url,{headers:{'If-Match':'"'+item.sha256+'"'}});}
test('private mirror only reads a pinned, manifest-listed object; absent configuration is harmless',async()=>{
 let calls=[];const fetchImpl=async(url,opts)=>{calls.push(url);assert.equal(opts.redirect,'manual');assert.equal(opts.headers.Authorization,'Bearer github-private-token');assert.equal(new URL(url).searchParams.get('ref'),'b'.repeat(40));return url.includes('mirror.json')?json({version:1,files:[item]}):response(bytes,200,{'Content-Length':'4'});};
 const args={response,json,allowedKey,fetchImpl};
 assert.deepEqual(await (await mirrorRequest(req('mirror-list'),env,'mirror-list',args)).json(),{version:1,configured:false,objects:[]});assert.equal(calls.length,0);
 const list=await (await mirrorRequest(req('mirror-list'),mirrorEnv,'mirror-list',args)).json();assert.equal(list.objects[0].source,'github-private');assert.equal(list.objects[0].sha256,item.sha256);assert.ok(!JSON.stringify(list).includes('github-private-token'));
 const res=await mirrorRequest(req('mirror-file'),mirrorEnv,'mirror-file',args);assert.equal(res.status,200);assert.deepEqual([...new Uint8Array(await res.arrayBuffer())],[1,2,3,4]);
 assert.equal((await mirrorRequest(req('mirror-file','ROMS/N64/unlisted.z64'),mirrorEnv,'mirror-file',args)).status,412);
 assert.equal((await mirrorRequest(req('mirror-file',item.key,'stale'),mirrorEnv,'mirror-file',args)).status,412);
 assert.equal(calls.filter(s=>s.includes('Owned%20Game.z64')).length,1);
 assert.throws(()=>validateMirrorManifest({version:1,files:[{...item,path:'../../secret'}]},allowedKey));
 assert.throws(()=>validateMirrorManifest({version:1,files:[item,item]},allowedKey));
});

test('private mirror rejects redirects without forwarding the repository credential',async()=>{
 for(const status of [301,302,303,307,308]){
  let calls=0;const fetchImpl=async(url,options)=>{calls++;assert.equal(new URL(url).host,'api.github.com');assert.equal(options.redirect,'manual');return new Response(null,{status,headers:{Location:'https://untrusted.example/collect'}});};
  const r=await mirrorRequest(req('mirror-list'),mirrorEnv,'mirror-list',{response,json,allowedKey,fetchImpl});
  assert.equal(r.status,502);assert.equal(calls,1);assert.equal(await r.text(),'Private GitHub mirror unavailable');
 }
});
