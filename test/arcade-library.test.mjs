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
  assert.equal(response.headers.get('X-Arcade-Revision'),'r2-auth-check-1');
  assert.match(response.headers.get('Access-Control-Expose-Headers'),/X-Arcade-Auth-Result/);
  assert.equal(await response.text(),'Unauthorized');
 }
 for(const auth of ['Bearer '+token,'bearer '+token,'ArcadeKey '+Buffer.from(token,'utf8').toString('base64')]){
  assert.equal((await list(auth)).status,200);
 }
 const denied=await handleArcadeLibrary(req('list',{collection:'comics'},{Authorization:'Bearer invalid'}),{...env,ARCADE_READ_TOKEN:''});
 assert.equal(denied.status,503);assert.equal(denied.headers.get('X-Arcade-Auth-Result'),'not-configured');
});
