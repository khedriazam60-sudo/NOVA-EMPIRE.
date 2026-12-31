const enc = new TextEncoder();
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/,"");
const fromB64u = (s) => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));
export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:210000,hash:"SHA-256"},key,256);
  return "pbkdf2$210000$"+b64u(salt)+"$"+b64u(bits);
}
export async function verifyPassword(password,stored) {
  const [scheme,it,salt,expected]=String(stored||"").split("$");
  if(scheme!=="pbkdf2" || Number(it)!==210000 || !salt || !expected) return false;
  const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:fromB64u(salt),iterations:210000,hash:"SHA-256"},key,256);
  const actual=b64u(bits);
  return actual.length===expected.length && [...actual].every((c,i)=>c===expected[i]);
}
async function sign(value,secret) {
 const key=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 return b64u(await crypto.subtle.sign("HMAC",key,enc.encode(value)));
}
export async function issueSession(user,secret) {
 const payload=b64u(enc.encode(JSON.stringify({sub:user.id,role:user.role,exp:Date.now()+7*86400000})));
 return payload+"."+await sign(payload,secret);
}
export async function readSession(request,secret) {
 const cookie=request.headers.get("Cookie")||"";
 const token=cookie.match(/(?:^|;\\s*)nexora_session=([^;]+)/)?.[1];
 if(!token || !secret) return null;
 const [payload,sig]=token.split(".");
 if(!payload || !sig || (await sign(payload,secret))!==sig) return null;
 try { const data=JSON.parse(new TextDecoder().decode(fromB64u(payload))); return data.exp>Date.now()?data:null; } catch { return null; }
}
export const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store",...headers}});
export const cookie=(token,maxAge=604800)=>"nexora_session="+token+"; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age="+maxAge;
export async function currentUser(request,env) {
 const session=await readSession(request,env.SESSION_SECRET);
 if(!session) return null;
 return await env.NEXORA_DB.prepare("SELECT id,email,display_name,role,status FROM members WHERE id=?").bind(session.sub).first();
}
