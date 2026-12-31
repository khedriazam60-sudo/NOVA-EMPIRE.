import {hashPassword,issueSession,json,cookie} from "./_auth.js";
export async function onRequestPost({request,env}) {
 try {
  const b=await request.json();
  if(!env.ADMIN_SETUP_KEY || String(b.setup_key||"")!==env.ADMIN_SETUP_KEY) return json({error:"کلید راه‌اندازی معتبر نیست."},403);
  const existing=await env.NEXORA_DB.prepare("SELECT id FROM members WHERE role='admin' LIMIT 1").first();
  if(existing) return json({error:"مدیر اصلی قبلاً ساخته شده است."},409);
  const email=String(b.email||"").trim().toLowerCase(), password=String(b.password||""), name=String(b.display_name||"مدیر NEXORA").slice(0,80);
  if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)||password.length<12) return json({error:"ایمیل معتبر و گذرواژه حداقل ۱۲ کاراکتری لازم است."},400);
  const id=crypto.randomUUID(), hash=await hashPassword(password);
  await env.NEXORA_DB.prepare("INSERT INTO members(id,email,display_name,password_hash,role) VALUES(?,?,?,?, 'admin')").bind(id,email,name,hash).run();
  const user={id,email,display_name:name,role:"admin"};
  return json({user},201,{"Set-Cookie":cookie(await issueSession(user,env.SESSION_SECRET))});
 } catch { return json({error:"راه‌اندازی مدیر انجام نشد."},500); }
}
