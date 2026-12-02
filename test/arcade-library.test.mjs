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
