import {verifyPassword,issueSession,json,cookie} from "../_auth.js";
export async function onRequestPost({request,env}) {
 try {
  const b=await request.json(), email=String(b.email||"").trim().toLowerCase(), password=String(b.password||"");
  const u=await env.NEXORA_DB.prepare("SELECT id,email,display_name,password_hash,role,status FROM members WHERE email=?").bind(email).first();
  if(!u || u.status!=="active" || !(await verifyPassword(password,u.password_hash))) return json({error:"ایمیل یا گذرواژه نادرست است."},401);
  const user={id:u.id,email:u.email,display_name:u.display_name,role:u.role};
  return json({user},200,{"Set-Cookie":cookie(await issueSession(user,env.SESSION_SECRET))});
 } catch { return json({error:"خطا در ورود."},500); }
}
