// Private read-only Arcade file API. Pairing writes only short-lived approval markers.
import {pairRequest,mirrorRequest} from './arcade-extra.mjs';
import {isDeviceAction,deviceRequest,deviceAuthorized} from './device-auth.mjs';
export const LIBRARY_ROUTE = '/__arcade_library/v1/';
const ORIGIN = 'https://to-shreds.github.io';
const PREFIXES = Object.freeze({roms:'ROMs/',comics:'Comics/',books:'Books/'});
const ROM_FORMATS = Object.freeze({
  n64:'z64 n64 v64 zip 7z',nes:'nes fds unf unif zip 7z',snes:'sfc smc fig swc zip 7z',
  gb:'gb dmg zip 7z',gameboy:'gb dmg zip 7z',gbc:'gbc cgb zip 7z',gameboycolor:'gbc cgb zip 7z',
  gba:'gba agb zip 7z',gameboyadvance:'gba agb zip 7z',genesis:'md gen smd bin zip 7z',
  megadrive:'md gen smd bin zip 7z',segamd:'md gen smd bin zip 7z',psx:'chd pbp iso img zip 7z',
  ps1:'chd pbp iso img zip 7z',playstation:'chd pbp iso img zip 7z',nds:'nds zip 7z',nintendods:'nds zip 7z',
  psp:'iso cso pbp zip 7z',atari:'a26 bin zip 7z',atari2600:'a26 bin zip 7z',arcade:'zip 7z',mame:'zip 7z',dos:'zip dosz iso'
});
// Folder names are compared case-insensitively; preserve original R2 object keys.
// Sega ROMS is an explicit legacy root supported for the owner's existing library.
const ROM_FOLDER_ALIASES = Object.freeze({
  nintendo64:'n64',nintendoentertainmentsystem:'nes',supernintendo:'snes',
  sega:'segamd',segaroms:'segamd',segagenesis:'segamd',
  atari2600roms:'atari2600',playstation1:'psx',playstationportable:'psp',msdos:'dos'
});
function normalizeFolder(value){
  const name=String(value||'').trim().toLowerCase().replace(/[ _-]+/g,'');
  return Object.hasOwn(ROM_FOLDER_ALIASES,name)?ROM_FOLDER_ALIASES[name]:name;
}
function romLocation(parts){
  if(parts[0]?.toLowerCase()==='roms'){
    if(parts.length<3)return {reason:'missing console folder'};
    const folder=normalizeFolder(parts[1]);
    return Object.hasOwn(ROM_FORMATS,folder)?{folder}:{reason:'unrecognized console folder'};
  }
  if(String(parts[0]||'').trim().toLowerCase().replace(/[ _-]+/g,'')==='segaroms'&&parts.length>=2)return {folder:'segamd'};
  return {reason:'outside supported ROM folders'};
}
export function allowedKey(key,collection) {
  if(typeof key!=='string'||key.length>1024||/[\u0000-\u001f\u007f\\]/.test(key))return false;
  const parts=key.split('/');
  if(parts.some(p=>!p||p.startsWith('.')))return false;
  const ext=/\.([^.]+)$/.exec(parts.at(-1))?.[1].toLowerCase();
  if(collection==='roms'){
    const {folder}=romLocation(parts);
    return Boolean(folder&&parts.at(-1).length<=255&&ROM_FORMATS[folder].split(' ').includes(ext));
  }
  return (collection==='comics'||collection==='books')&&key.startsWith(PREFIXES[collection])&&['cbz','pdf'].includes(ext);
}
function collectionFor(key){return Object.keys(PREFIXES).find(c=>allowedKey(key,c));}
// A bounded metadata-only view of possible ROM folders, not file names.
// Use the same folder classification as catalog discovery and file access.
const ROM_EXTENSIONS = new Set(Object.values(ROM_FORMATS).flatMap(v=>v.split(' ')));
function folderHint(value){
  const normalized=normalizeFolder(value);
  return normalized==='roms'||normalized==='rom'||Object.hasOwn(ROM_FORMATS,normalized);
}
function inspectRomLayout(objects){
  const folders=new Map();
  let files=0,markers=0,unrelated=0;
  for(const o of objects){
    if(typeof o.key!=='string')continue;
    const marker=o.customMetadata?.resourcetype==='<collection />'||o.key.endsWith('/');
    const parts=o.key.replace(/\/$/,'').split('/');
    const parent=marker?parts:parts.slice(0,-1);
    const ext=marker?'':(/\.([^.\/]+)$/.exec(parts.at(-1))?.[1]||'').toLowerCase();
    if(marker)markers++;else files++;
    if(!parent.some(folderHint)&&!ROM_EXTENSIONS.has(ext)){if(!marker)unrelated++;continue;}
    const path=parent.slice(0,3).join('/')+(parent.length>3?'/…':'')||'(bucket root)';
    let group=folders.get(path);
    if(!group){group={path,markers:0,files:0,eligible:0,excluded:Object.create(null),extensions:Object.create(null)};folders.set(path,group);}
    if(marker){group.markers++;continue;}
    group.files++;
    const safeExt=/^[a-z0-9]{1,16}$/.test(ext)?ext:'(other or none)';
    group.extensions[safeExt]=(group.extensions[safeExt]||0)+1;
    let reason;const location=romLocation(parts);
    if(!Number.isSafeInteger(o.size)||o.size<=0)reason='empty file';
    else if(location.reason)reason=location.reason;
    else if(!ROM_FORMATS[location.folder].split(' ').includes(ext))reason='unsupported extension for console';
    else if(parts.at(-1).length>255)reason='filename too long for client';
    else if(!allowedKey(o.key,'roms'))reason='invalid or hidden path';
    else group.eligible++;
    if(reason)group.excluded[reason]=(group.excluded[reason]||0)+1;
  }
  return {files,markers,unrelated,folders:[...folders.values()]};
}

// Preserve the legacy bearer format for simple keys; encode arbitrary UTF-8 keys
// for safe HTTP header transport, including spaces and punctuation.
function encodedAuthorization(key){
  const bytes=new TextEncoder().encode(key);let binary='';
  for(let i=0;i<bytes.length;i+=8192)binary+=String.fromCharCode(...bytes.subarray(i,i+8192));
  return 'ArcadeKey '+btoa(binary);
}
function validToken(token){return typeof token==='string'&&token.length>0;}
function equal(a,b){
  if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;
  let n=0;for(let i=0;i<a.length;i++)n|=a.charCodeAt(i)^b.charCodeAt(i);return n===0;
}
// Accept either supported wire format for simple keys, without changing the secret.
function matchesAuthorization(header,key){
  if(typeof header!=='string')return false;
  const space=header.indexOf(' ');
  if(space<1)return false;
  const scheme=header.slice(0,space).toLowerCase(), value=header.slice(space+1);
  if(scheme==='arcadekey')return equal('ArcadeKey '+value,encodedAuthorization(key));
  if(scheme==='bearer'&&/^[A-Za-z0-9_-]+$/.test(key))return equal(value,key);
  return false;
}
function response(body,status=200,headers={}){
  return new Response(body,{status,headers:{'Access-Control-Allow-Origin':ORIGIN,
    'Access-Control-Allow-Methods':'GET, POST, OPTIONS','Access-Control-Allow-Headers':'Authorization, If-Match, Content-Type',
    'Access-Control-Expose-Headers':'Content-Length, ETag, X-Arcade-Auth-Result, X-Arcade-Revision, CF-Ray','Vary':'Origin',
    'X-Arcade-Revision':'r2-flex-layout-1',
    'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff',...headers}});
}
function json(data,status=200){return response(JSON.stringify(data),status,{'Content-Type':'application/json; charset=utf-8'});}
export async function handleArcadeLibrary(request,env){
  const url=new URL(request.url),origin=request.headers.get('Origin');
  const action=url.pathname.slice(LIBRARY_ROUTE.length);
  if(isDeviceAction(action)){
    if(request.method==='OPTIONS')return origin===ORIGIN?response(null,204):response('Origin not allowed',403);
    return deviceRequest(request,env,action,{response,json});
  }
  if(origin&&origin!==ORIGIN)return response('Origin not allowed',403);
  const pairing=action==='pair-approve'||action==='pair-claim';
  if(request.method==='OPTIONS')return response(null,204);
  if(pairing?request.method!=='POST':request.method!=='GET')return response('Read-only library',405,{Allow:pairing?'POST, OPTIONS':'GET, OPTIONS'});
  const token=env.ARCADE_READ_TOKEN;
  const configured=validToken(token)&&token!==env.PASSWORD&&token!==env.USERNAME;
  const auth=request.headers.get('Authorization');
  if(pairing){if(action==='pair-approve'&&!configured)return response('Library access is not configured',503,{'X-Arcade-Auth-Result':'not-configured'});return pairRequest(request,env,action,{response,json,configured,authenticated:configured&&matchesAuthorization(auth,token)});}
  const device=typeof auth==='string'&&/^Bearer arcdev1_[a-f0-9]{64}$/i.test(auth);
  if(!device&&!configured)return response('Library access is not configured',503,{'X-Arcade-Auth-Result':'not-configured'});
  if(!auth)return response('Unauthorized',401,{'X-Arcade-Auth-Result':'missing-header'});
  if(device?!(await deviceAuthorized(request,env)):!matchesAuthorization(auth,token))return response('Unauthorized',401,{'X-Arcade-Auth-Result':'key-rejected'});
  if(action==='mirror-list'||action==='mirror-file')return mirrorRequest(request,env,action,{response,json,allowedKey});
  if(action==='layout'){
    const cursor=url.searchParams.get('cursor')||undefined;
    if(cursor&&cursor.length>4096)return response('Invalid cursor',400);
    const result=await env.bucket.list({limit:500,cursor,include:['customMetadata']});
    return json({version:1,...inspectRomLayout(result.objects),cursor:result.truncated?result.cursor:null});
  }
  if(action==='list'){
    const collection=url.searchParams.get('collection');
    if(!Object.hasOwn(PREFIXES,collection))return response('Unknown collection',400);
    const cursor=url.searchParams.get('cursor')||undefined;
    if(cursor&&cursor.length>4096)return response('Invalid cursor',400);
    // R2 prefixes are case-sensitive. Scan metadata in bounded pages to find all
    // ROM root spellings and the explicit legacy Sega root. Never return unrelated keys.
    const result=await env.bucket.list({...(collection==='roms'?{}:{prefix:PREFIXES[collection]}),cursor,limit:250,include:['customMetadata']});
    const objects=result.objects.filter(o=>o.customMetadata?.resourcetype!=='<collection />'&&allowedKey(o.key,collection)&&Number.isSafeInteger(o.size)&&o.size>0)
      .map(o=>({key:o.key,size:o.size,etag:o.etag,version:o.version}));
    return json({version:1,objects,cursor:result.truncated?result.cursor:null});
  }
  if(action==='file'){
    const key=url.searchParams.get('key'),collection=collectionFor(key);
    if(!collection)return response('File not available in the library',404);
    const etag=request.headers.get('If-Match'),version=url.searchParams.get('version');
    if(!etag||!/^"[A-Za-z0-9_-]{1,128}"$/.test(etag)||!version||version.length>256)return response('Refresh the library before downloading',428);
    const object=await env.bucket.get(key,{onlyIf:new Headers({'If-Match':etag})});
    if(!object)return response('File not found',404);
    if(!('body' in object)||object.version!==version||object.httpEtag!==etag||object.customMetadata?.resourcetype==='<collection />'){
      if('body' in object)await object.body.cancel();
      return response('File changed; refresh the library',412);
    }
    // R2 streams the object. Never buffer a full book in Worker memory.
    return response(object.body,200,{'Content-Type':'application/octet-stream','Content-Length':String(object.size),'ETag':object.httpEtag});
  }
  return response('Not Found',404);
}
