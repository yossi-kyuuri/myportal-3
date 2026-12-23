const J=(x,s=200)=>Response.json(x,{status:s,headers:{"Cache-Control":"no-store"}});
const E=new TextEncoder(),D=new TextDecoder();
const b64=x=>btoa(String.fromCharCode(...new Uint8Array(x))).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
const un64=x=>Uint8Array.from(atob(x.replace(/-/g,"+").replace(/_/g,"/")+"===".slice((x.length+3)%4)),c=>c.charCodeAt(0));
async function hk(env){if(!env.SESSION_SECRET||env.SESSION_SECRET.length<32)throw Error("SESSION_SECRET missing");return crypto.subtle.importKey("raw",E.encode(env.SESSION_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"])}
async function issue(env,p){const a=b64(E.encode(JSON.stringify({...p,exp:Date.now()+86400000})));return a+"."+b64(await crypto.subtle.sign("HMAC",await hk(env),E.encode(a)))}
async function sess(req,env){
  const path=new URL(req.url).pathname;
  const diagnostic=env.CF_PAGES_BRANCH==="myportal-4.0"&&/\/api\/v4\/(?:me|admin\/login|__diag\/pbkdf2)$/.test(path);
  const log=(reason)=>{if(diagnostic)console.error("[MyPortal session diagnostic]",{path,reason,hasCookie:!!(req.headers.get("Cookie")||"").length})};
  const c=(req.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("mp4="));
  if(!c){log("cookie_missing");return null}
  try{
    const z=c.slice(4).split(".");
    if(z.length!==2||!z[0]||!z[1]){log("cookie_format_invalid");return null}
    const k=await hk(env);
    if(!await crypto.subtle.verify("HMAC",k,un64(z[1]),E.encode(z[0]))){log("signature_invalid");return null}
    const p=JSON.parse(D.decode(un64(z[0])));
    if(!p.exp||p.exp<=Date.now()){log("session_expired");return null}
    log("session_valid");
    return p;
  }catch(e){log("session_parse_or_crypto_error");return null}
}
const ck=v=>"mp4="+v+"; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=86400";
const clear="mp4=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
const out=(x,s,c)=>new Response(JSON.stringify(x),{status:s||200,headers:{"Content-Type":"application/json","Cache-Control":"no-store",...(c?{"Set-Cookie":c}:{})}});
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const tname=v=>v===null?"null":(v?.constructor?.name||typeof v);
const diagLog=(path,stage,extra={})=>console.error("[MyPortal diagnostic]",{path,method:"POST",stage,...extra});
async function ph(p,s,path="unknown"){
  diagLog(path,"hash_inputs",{
    pwType:typeof p,
    saltType:tname(s),
    saltIsBufferSource:s instanceof Uint8Array||s instanceof ArrayBuffer||ArrayBuffer.isView(s),
    saltByteLength:s&&typeof s.byteLength==="number"?s.byteLength:null,
    encType:tname(E),
    subtleType:typeof crypto.subtle
  });
  let keyData;
  try{keyData=E.encode(p)}catch(e){diagLog(path,"password_hash_encode",{errorName:e?.name,errorMessage:String(e?.message??"").slice(0,200)});throw e}
  let k;
  try{k=await crypto.subtle.importKey("raw",keyData,"PBKDF2",false,["deriveBits"])}catch(e){diagLog(path,"password_hash_importKey",{errorName:e?.name,errorMessage:String(e?.message??"").slice(0,200)});throw e}
  let bits;
  try{bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:s,iterations:210000,hash:"SHA-256"},k,256)}catch(e){diagLog(path,"password_hash_deriveBits",{errorName:e?.name,errorMessage:String(e?.message??"").slice(0,200)});throw e}
  return b64(bits);
}
async function pbkdf2SelfTest(){
  const t0=Date.now();
  const fixedPw="selftest-not-a-user";
  const fixedSalt=new Uint8Array([0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]);
  const result={stage:"pbkdf2_selftest"};
  try{
    const key=await crypto.subtle.importKey("raw",E.encode(fixedPw),"PBKDF2",false,["deriveBits"]);
    result.importKey="ok";
    try{
      const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:fixedSalt,iterations:210000,hash:"SHA-256"},key,256);
      result.deriveBits="ok";
      result.derivedByteLength=bits.byteLength;
    }catch(e){
      result.deriveBits="failed";
      result.errorName=e?.name;
      result.errorMessage=String(e?.message??"").slice(0,200);
    }
  }catch(e){
    result.importKey="failed";
    result.errorName=e?.name;
    result.errorMessage=String(e?.message??"").slice(0,200);
  }
  result.wallClockElapsedMs=Date.now()-t0;
  console.error("[MyPortal diagnostic]",result);
  return result;
}
// Temporary PBKDF2 diagnostic guard: Preview branch + authenticated admin only.
const __diagState={count:0,lastAt:0};
function __diagAllowed(){const now=Date.now();if(__diagState.count>=3||now-__diagState.lastAt<5000)return false;__diagState.count++;__diagState.lastAt=now;return true}
async function read(r){try{return await r.json()}catch{return null}}
function safe(raw){try{const u=new URL(raw),h=u.hostname.toLowerCase();if(u.protocol!=="https:"||u.username||u.password||h==="localhost"||h.endsWith(".local")||h==="127.0.0.1"||h==="169.254.169.254"||/^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(h))return null;return u}catch{return null}}
async function me(req,env){const s=await sess(req,env);if(!s)return null;if(s.role==="admin")return s;const u=await env.DB.prepare("SELECT id,username,blocked FROM users WHERE id=?").bind(s.id).first();return u&&!u.blocked?{...s,username:u.username}:null}
async function isAdmin(req,env){return (await me(req,env))?.role==="admin"}
async function allowed(env,u){const h=u.hostname.toLowerCase();if(h==="unityroom.com"||h.endsWith(".unityroom.com"))return true;const {results=[]}=await env.DB.prepare("SELECT hostname FROM allowed_hosts").all();return results.some(x=>h===x.hostname||h.endsWith("."+x.hostname))}
async function limited(env,req,k){const ip=(req.headers.get("CF-Connecting-IP")||"unknown").slice(0,64);await env.DB.prepare("DELETE FROM auth_attempts WHERE created_at < datetime('now','-20 minutes')").run();const x=await env.DB.prepare("SELECT COUNT(*) n FROM auth_attempts WHERE ip=? AND kind=? AND created_at>datetime('now','-10 minutes')").bind(ip,k).first();if(x.n>=8)return false;await env.DB.prepare("INSERT INTO auth_attempts(ip,kind) VALUES(?,?)").bind(ip,k).run();return true}
export async function onRequest({request,env}){const p=new URL(request.url).pathname.replace(/^\/api\/v4\/?/,""),m=request.method;let stage="request";try{
if(!env.DB)return J({error:"D1 binding DB is missing"},500);
if(m!=="GET"&&request.headers.get("Origin")!==new URL(request.url).origin)return J({error:"Origin check failed"},403);
if(p==="__diag/pbkdf2"){if(m!=="GET")return J({error:"Method Not Allowed"},405);if(env.CF_PAGES_BRANCH!=="myportal-4.0")return J({error:"Not found"},404);if(!await isAdmin(request,env))return J({error:"管理者認証が必要です"},401);if(!__diagAllowed())return J({error:"diag_rate_limited"},429);return J(await pbkdf2SelfTest())}
if(p==="register"&&m==="POST"){
stage="register_read";
const b=await read(request),n=String(b?.username||"").trim(),pw=String(b?.password||"");
if(!/^[A-Za-z0-9_-]{3,24}$/.test(n)||pw.length<8||pw.length>128)return J({error:"ユーザー名は英数字等3〜24文字、パスワードは8〜128文字です"},400);
stage="register_rate_limit";
if(!await limited(env,request,"register"))return J({error:"試行回数制限です"},429);
const s=rnd(16);
stage="register_password_hash";
const hashStarted=performance.now();
const h=await ph(pw,s,"register");
console.log("[MyPortal diagnostic]",{stage:"register_password_hash_complete",elapsedMs:Math.round(performance.now()-hashStarted)});
stage="register_database_insert";
let r;
try{
r=await env.DB.prepare("INSERT INTO users(username,salt,password_hash) VALUES(?,?,?)").bind(n,b64(s),h).run();
}catch(e){
const message=String(e?.message||"");
if(message.includes("UNIQUE constraint failed")&&message.includes("users.username"))return J({error:"ユーザー名は使用済みです"},409);
console.error("[MyPortal diagnostic]",{stage,errorName:e?.name||"Error"});
return J({error:"ユーザー登録の保存に失敗しました"},500);
}
stage="register_session_issue";
try{
const t=await issue(env,{id:r.meta.last_row_id,role:"user"});
return out({ok:true},201,ck(t));
}catch(e){
console.error("[MyPortal diagnostic]",{stage,errorName:e?.name||"Error"});
return J({error:"登録情報は保存されましたが、ログイン状態を作成できませんでした。ログインをお試しください"},500);
}
}
if(p==="login"&&m==="POST"){stage="login_read";const b=await read(request);if(b?.role==="admin"){stage="admin_rate_limit";if(!await limited(env,request,"admin"))return J({error:"試行回数制限です"},429);stage="admin_key_check";const a=E.encode(String(b.password||"")),z=E.encode(env.ADMIN_KEY||"");let d=a.length^z.length;for(let i=0;i<Math.max(a.length,z.length);i++)d|=(a[i]||0)^(z[i]||0);if(!z.length||d)return J({error:"管理者認証に失敗しました"},401);stage="admin_session_issue";return out({ok:true},200,ck(await issue(env,{id:"admin",role:"admin"})))}
stage="login_rate_limit";if(!await limited(env,request,"login"))return J({error:"試行回数制限です"},429);stage="login_user_lookup";const u=await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(String(b?.username||"").trim()).first();if(!u||u.blocked)return J({error:"ログインできません"},401);stage="login_password_hash";const loginHashStarted=performance.now();const loginHash=await ph(String(b?.password||""),un64(u.salt),"login");console.log("[MyPortal diagnostic]",{stage:"login_password_hash_complete",elapsedMs:Math.round(performance.now()-loginHashStarted)});if(loginHash!==u.password_hash)return J({error:"ログインできません"},401);stage="login_session_issue";return out({ok:true},200,ck(await issue(env,{id:u.id,role:"user"})))}
if(p==="logout"&&m==="POST")return out({ok:true},200,clear);
if(p==="me"&&m==="GET"){const x=await me(request,env);return J(x?{loggedIn:true,username:x.username||"管理者",role:x.role}:{loggedIn:false})}
if(p==="sites"&&m==="GET"){if(!await me(request,env))return J({error:"ログインしてください"},401);const x=await env.DB.prepare("SELECT l.id,l.title,l.url,l.category,l.description,COALESCE(s.preview_enabled,1) preview_enabled FROM links l LEFT JOIN link_settings s ON s.link_id=l.id ORDER BY l.title").all();return J(x.results||[])}
if(p==="check"&&m==="GET"){if(!await me(request,env))return J({error:"ログインしてください"},401);const u=safe(new URL(request.url).searchParams.get("url")||"");return J({allowed:!!u&&await allowed(env,u),url:u?u.href:undefined,error:u?undefined:"HTTPSの公開URLのみ利用できます"})}
if(p==="admin/login"&&m==="GET")return J({ok:await isAdmin(request,env)});
if(p==="admin/sites"&&m==="GET"){if(!await isAdmin(request,env))return J({error:"管理者認証が必要です"},401);const s=await env.DB.prepare("SELECT l.id,l.title,l.url,l.category,l.description,COALESCE(x.preview_enabled,1) preview_enabled FROM links l LEFT JOIN link_settings x ON x.link_id=l.id ORDER BY l.title").all(),h=await env.DB.prepare("SELECT hostname FROM allowed_hosts ORDER BY hostname").all();return J({sites:s.results||[],hosts:h.results||[]})}
if(p==="admin/sites"&&m==="POST"){if(!await isAdmin(request,env))return J({error:"管理者認証が必要です"},401);const b=await read(request),u=safe(b?.url),title=String(b?.title||"").trim().slice(0,80);if(!u||!title)return J({error:"名前とHTTPS URLを確認してください"},400);try{const r=await env.DB.prepare("INSERT INTO links(title,url,category,description) VALUES(?,?,?,?)").bind(title,u.href,String(b.category||"その他").slice(0,40),String(b.description||"").slice(0,240)).run();await env.DB.prepare("INSERT OR IGNORE INTO allowed_hosts(hostname) VALUES(?)").bind(u.hostname.toLowerCase()).run();return J({ok:true,id:r.meta.last_row_id},201)}catch{return J({error:"登録できません。URL重複を確認してください"},409)}}
if(p==="admin/sites"&&m==="DELETE"){if(!await isAdmin(request,env))return J({error:"管理者認証が必要です"},401);const id=Number((await read(request))?.id);if(!Number.isSafeInteger(id)||id<1)return J({error:"ID不正"},400);await env.DB.prepare("DELETE FROM links WHERE id=?").bind(id).run();await env.DB.prepare("DELETE FROM link_settings WHERE link_id=?").bind(id).run();return J({ok:true})}
if(p==="admin/hosts"&&(m==="POST"||m==="DELETE")){if(!await isAdmin(request,env))return J({error:"管理者認証が必要です"},401);const h=String((await read(request))?.hostname||"").toLowerCase().trim();if(m==="POST"){if(!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(h))return J({error:"ドメイン名が不正です"},400);await env.DB.prepare("INSERT OR IGNORE INTO allowed_hosts(hostname) VALUES(?)").bind(h).run()}else await env.DB.prepare("DELETE FROM allowed_hosts WHERE hostname=?").bind(h).run();return J({ok:true})}
if(p==="admin/preview"&&m==="POST"){if(!await isAdmin(request,env))return J({error:"管理者認証が必要です"},401);const b=await read(request),id=Number(b?.id);if(!Number.isSafeInteger(id)||id<1)return J({error:"ID不正"},400);await env.DB.prepare("INSERT INTO link_settings(link_id,preview_enabled) VALUES(?,?) ON CONFLICT(link_id) DO UPDATE SET preview_enabled=excluded.preview_enabled").bind(id,b.enabled?1:0).run();return J({ok:true})}
if(p==="admin/users"&&m==="GET"){if(!await isAdmin(request,env))return J({error:"管理者認証が必要です"},401);const x=await env.DB.prepare("SELECT id,username,blocked,block_reason,created_at FROM users ORDER BY id DESC LIMIT 500").all();return J(x.results||[])}
if(p==="admin/users/block"&&m==="POST"){if(!await isAdmin(request,env))return J({error:"管理者認証が必要です"},401);const b=await read(request),id=Number(b?.id);if(!Number.isSafeInteger(id)||id<1)return J({error:"ID不正"},400);await env.DB.prepare("UPDATE users SET blocked=?,block_reason=? WHERE id=?").bind(b.blocked?1:0,b.blocked?String(b.reason||"").slice(0,240):"",id).run();return J({ok:true})}
return J({error:"Not found"},404)
}catch(e){console.error("[MyPortal diagnostic]",{path:p,method:m,stage,errorName:e?.name||"Error"});return J({error:"サーバー内部エラー"},500)}}