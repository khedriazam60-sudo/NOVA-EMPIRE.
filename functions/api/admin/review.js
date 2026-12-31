import {currentUser,json} from "../_auth.js";
export async function onRequestPost({request,env}) {
 const u=await currentUser(request,env); if(!u || u.role!=="admin") return json({error:"دسترسی مدیر لازم است."},403);
 try {
  const b=await request.json(), id=String(b.id||""), status=String(b.status||""), note=String(b.note||"").slice(0,500);
  if(!id || !["under_review","approved","rejected","completed"].includes(status)) return json({error:"درخواست نامعتبر است."},400);
  const found=await env.NEXORA_DB.prepare("SELECT id FROM wallet_requests WHERE id=?").bind(id).first();
  if(!found) return json({error:"درخواست پیدا نشد."},404);
  await env.NEXORA_DB.prepare("UPDATE wallet_requests SET status=?,review_note=?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?").bind(status,note,id).run();
  await env.NEXORA_DB.prepare("INSERT INTO admin_audit_log(id,admin_member_id,action,target_type,target_id,details_json) VALUES(?,?,?,?,?,?)").bind(crypto.randomUUID(),u.id,"wallet_request_"+status,"wallet_request",id,JSON.stringify({note})).run();
  return json({ok:true});
 } catch { return json({error:"ثبت نتیجه بررسی ناموفق بود."},500); }
}
