import {hashPassword,issueSession,json,cookie} from "../_auth.js";
export async function onRequestPost({request,env}) {
 try {
  const body=await request.json(); const email=String(body.email||"").trim().toLowerCase(); const password=String(body.password||""); const name=String(body.display_name||"").trim().slice(0,80);
  if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || password.length<10) return json({error:"ایمیل معتبر و گذرواژه حداقل ۱۰ کاراکتری لازم است."},400);
  const exists=await env.NEXORA_DB.prepare("SELECT id FROM members WHERE email=?").bind(email).first();
  if(exists) return json({error:"این ایمیل قبلاً ثبت شده است."},409);
  const id=crypto.randomUUID(), hash=await hashPassword(password);
  await env.NEXORA_DB.prepare("INSERT INTO members(id,email,display_name,password_hash) VALUES(?,?,?,?)").bind(id,email,name,hash).run();
  const user={id,email,display_name:name,role:"member"};
  return json({user},{201,headers:{"Set-Cookie":cookie(await issueSession(user,env.SESSION_SECRET))}});
 } catch { return json({error:"خطا در ثبت‌نام."},500); }
}
