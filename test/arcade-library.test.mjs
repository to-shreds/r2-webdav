import {test} from 'node:test';
import assert from 'node:assert/strict';
import {handleArcadeLibrary,allowedKey,LIBRARY_ROUTE} from '../src/arcade-library.mjs';
const token='a'.repeat(40),origin='https://to-shreds.github.io';
const item={key:'Comics/Series/A #1.cbz',size:4,etag:'abcd',httpEtag:'"abcd"',version:'v1'};
const bucket={list:async()=>({objects:[item,{...item,key:'Comics/.hidden.cbz'},{...item,key:'Media/private.pdf'}],truncated:false}),get:async()=>({...item,body:new Blob([new Uint8Array([1,2,3,4])]).stream()})};
const env={ARCADE_READ_TOKEN:token,USERNAME:'user',PASSWORD:'different',bucket};
function req(action,params={},headers={},method='GET'){
 const url=new URL(LIBRARY_ROUTE+action,'https://arcade.test.workers.dev');
 for(const [k,v] of Object.entries(params))url.searchParams.set(k,v);
 return new Request(url,{method,headers:{Authorization:'Bearer '+token,Origin:origin,...headers}});
}
test('read-only access and scope',async()=>{
 assert.equal((await handleArcadeLibrary(req('list',{collection:'comics'},{Authorization:'bad'}),env)).status,401);
 assert.equal((await handleArcadeLibrary(req('list',{collection:'comics'}, {},'DELETE'),env)).status,405);
 assert.equal((await handleArcadeLibrary(req('list',{collection:'comics'},{Origin:'https://evil.example'}),env)).status,403);
 assert.equal((await handleArcadeLibrary(req('list',{collection:'comics'}),{...env,ARCADE_READ_TOKEN:undefined})).status,503);
 const res=await handleArcadeLibrary(req('list',{collection:'comics'}),env);
 assert.equal(res.headers.get('Access-Control-Allow-Origin'),origin);assert.equal((await res.json()).objects.length,1);
 assert.ok(allowedKey('ROMs/N64/game.z64','roms'));assert.ok(!allowedKey('ROMs/N64/../game.z64','roms'));
});
test('streams bytes and rejects stale versions',async()=>{
 const read=(version,etag='"abcd"')=>handleArcadeLibrary(req('file',{key:item.key,version},{'If-Match':etag}),env);
 const res=await read('v1');assert.equal(res.status,200);assert.equal(res.headers.get('Content-Length'),'4');assert.deepEqual([...new Uint8Array(await res.arrayBuffer())],[1,2,3,4]);
 assert.equal((await read('old')).status,412);assert.equal((await read('v1','"stale"')).status,412);
});

test('nonempty keys of any length and characters authenticate exactly',async()=>{
 for(const key of ['a','short','password!@#$%',' leading and trailing ','café 🔑','a'.repeat(512),'!'.repeat(1024)]){
  const auth=value=>/^[A-Za-z0-9_-]+$/.test(value)?'Bearer '+value:'ArcadeKey '+Buffer.from(value,'utf8').toString('base64');
  const current={...env,ARCADE_READ_TOKEN:key};
  const list=authorization=>handleArcadeLibrary(req('list',{collection:'comics'},{Authorization:authorization}),current);
  assert.equal((await list(auth(key))).status,200);
  assert.equal((await list(auth(key+'x'))).status,401);
  assert.equal((await list('')).status,401);
  assert.equal((await handleArcadeLibrary(req('list',{collection:'comics'},{Authorization:auth(key)},'PUT'),current)).status,405);
 }
 for(const invalid of ['',undefined,env.USERNAME,env.PASSWORD]){
  assert.equal((await handleArcadeLibrary(req('list',{collection:'comics'}),{...env,ARCADE_READ_TOKEN:invalid})).status,503);
 }
});

test('diagnostic response distinguishes missing and mismatched headers without secret exposure',async()=>{
 const list=auth=>handleArcadeLibrary(req('list',{collection:'comics'},{Authorization:auth}),env);
 for(const [auth,result] of [['','missing-header'],['Bearer invalid','key-rejected'],['Basic abc','key-rejected']]){
  const response=await list(auth);assert.equal(response.status,401);
  assert.equal(response.headers.get('X-Arcade-Auth-Result'),result);
  assert.equal(response.headers.get('X-Arcade-Revision'),'r2-flex-layout-1');
  assert.match(response.headers.get('Access-Control-Expose-Headers'),/X-Arcade-Auth-Result/);
  assert.equal(await response.text(),'Unauthorized');
 }
 for(const auth of ['Bearer '+token,'bearer '+token,'ArcadeKey '+Buffer.from(token,'utf8').toString('base64')]){
  assert.equal((await list(auth)).status,200);
 }
 const denied=await handleArcadeLibrary(req('list',{collection:'comics'},{Authorization:'Bearer invalid'}),{...env,ARCADE_READ_TOKEN:''});
 assert.equal(denied.status,503);assert.equal(denied.headers.get('X-Arcade-Auth-Result'),'not-configured');
});

test('authenticated folder diagnostic reports exclusions and cursor without exposing file names',async()=>{
 const files=[
  {key:'ROMs/N64/game.z64',size:500},
  {key:'roms/N64/other.z64',size:100},
  {key:'ROMs/Nintendo 64/another.n64',size:100},
  {key:'ROMs/NES/game.rar',size:200},
  {key:'ROMs/N64/empty.z64',size:0},
  {key:'ROMs/N64',size:0,customMetadata:{resourcetype:'<collection />'}},
  {key:'ROMs/flat.z64',size:5},
  {key:'Other/private.txt',size:10},
  {key:'Nested/ROMs/GBA/game.gba',size:99}
 ];
 let reads=0;
 const fixture={...env,bucket:{list:async(options)=>{reads++;assert.equal(options.cursor,'next');return {objects:files,truncated:true,cursor:'more'}},get:()=>assert.fail('diagnostic must not read bodies')}};
 const call=(headers={},method='GET')=>handleArcadeLibrary(req('layout',{cursor:'next'},headers,method),fixture);
 assert.equal((await call({Authorization:''})).status,401);assert.equal(reads,0);
 assert.equal((await call({},'POST')).status,405);assert.equal(reads,0);
 const response=await call();assert.equal(response.status,200);assert.equal(response.headers.get('X-Arcade-Revision'),'r2-flex-layout-1');
 const body=await response.json();assert.equal(reads,1);assert.equal(body.cursor,'more');assert.equal(body.files,8);assert.equal(body.markers,1);assert.equal(body.unrelated,1);
 const byPath=Object.fromEntries(body.folders.map(g=>[g.path,g]));
 assert.equal(byPath['ROMs/N64'].eligible,1);assert.equal(byPath['ROMs/N64'].markers,1);assert.equal(byPath['ROMs/N64'].excluded['empty file'],1);
 assert.equal(byPath['roms/N64'].eligible,1);
 assert.equal(byPath['ROMs/Nintendo 64'].eligible,1);
 assert.equal(byPath['ROMs/NES'].excluded['unsupported extension for console'],1);
 assert.equal(byPath['ROMs'].excluded['missing console folder'],1);
 assert.equal(byPath['Nested/ROMs/GBA'].excluded['outside supported ROM folders'],1);
 assert.ok(!JSON.stringify(body).includes('private.txt'));assert.ok(!JSON.stringify(body).includes('game.z64'));
});

test('existing mixed-case and legacy roots list all 3044 ROM candidates without rewriting keys',async()=>{
 const groups=[['ROMS/Atari',535,'zip'],['ROMS/GBC',577,'zip'],['ROMS/N64',1,'z64'],['ROMS/NES',1047,'zip'],['Sega ROMS',884,'zip']];
 const expected=groups.flatMap(([dir,n,ext])=>Array.from({length:n},(_,i)=>({key:dir+'/fixture-'+i+'.'+ext,size:4,etag:'abcd',version:'v1'})));
 const entries=[...expected,{...item,key:'ROMS/NES/game.cfg'},...Array.from({length:6},(_,i)=>({...item,key:'Other/private-'+i+'.txt'})),{key:'ROMS/N64',size:0,customMetadata:{resourcetype:'<collection />'}}];
 let reads=0,downloads=0;
 const fixture={...env,bucket:{
  list:async({prefix,cursor,limit})=>{reads++;assert.equal(prefix,undefined,'root scan covers case variants and legacy root');const start=Number(cursor||0),end=start+limit;return {objects:entries.slice(start,end),truncated:end<entries.length,cursor:String(end)};},
  get:async(key,{onlyIf})=>{downloads++;assert.equal(key,'Sega ROMS/fixture-0.zip');assert.equal(onlyIf.get('If-Match'),'"abcd"');return {...expected.find(x=>x.key===key),httpEtag:'"abcd"',body:new Blob([new Uint8Array([1,2,3,4])]).stream()};}
 }};
 let cursor,found=[];
 do{const p=await handleArcadeLibrary(req('list',{collection:'roms',...(cursor?{cursor}:{})}),fixture);assert.equal(p.status,200);const d=await p.json();found.push(...d.objects);cursor=d.cursor;}while(cursor);
 assert.deepEqual(found,expected);assert.equal(found.length,3044);assert.equal(reads,13);assert.equal(downloads,0);
 const file=await handleArcadeLibrary(req('file',{key:'Sega ROMS/fixture-0.zip',version:'v1'},{'If-Match':'"abcd"'}),fixture);
 assert.equal(file.status,200);assert.deepEqual([...new Uint8Array(await file.arrayBuffer())],[1,2,3,4]);assert.equal(downloads,1);
 for(const key of ['Media/a.zip','Other/Sega ROMS/a.zip','ROMS/NES/game.cfg','ROMS/N64/../game.z64','Sega ROMS/.hidden.zip']){
  assert.equal((await handleArcadeLibrary(req('file',{key,version:'v1'},{'If-Match':'"abcd"'}),fixture)).status,404);
 }
 assert.equal(downloads,1);
 assert.ok(allowedKey('ROMS/Atari 2600 ROMS/game.zip','roms'));
 assert.ok(allowedKey('ROMs/Sega/game.md','roms'));
});
