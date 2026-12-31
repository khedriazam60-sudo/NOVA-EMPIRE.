import {currentUser,json} from "../_auth.js";
export async function onRequestGet({request,env}) {
 const u=await currentUser(request,env); if(!u) return json({error:"ابتدا وارد شوید."},401);
 const rows=await env.NEXORA_DB.prepare("SELECT id,request_type,asset,network,amount,wallet_address,tx_hash,status,review_note,created_at FROM wallet_requests WHERE member_id=? ORDER BY created_at DESC LIMIT 100").bind(u.id).all();
 return json({requests:rows.results||[]});
}
export async function onRequestPost({request,env}) {
 const u=await currentUser(request,env); if(!u) return json({error:"ابتدا وارد شوید."},401);
 try {
  const b=await request.json(), type=String(b.request_type||""), amount=String(b.amount||"").trim(), address=String(b.wallet_address||"").trim(), tx=String(b.tx_hash||"").trim();
  if(!["deposit","withdrawal"].includes(type) || !/^(?:0|[1-9]\\d{0,9})(?:\\.\\d{1,8})?$/.test(amount) || Number(amount)<=0) return json({error:"نوع درخواست یا مبلغ معتبر نیست."},400);
  if(type==="withdrawal" && !/^0x[a-fA-F0-9]{40}$/.test(address)) return json({error:"آدرس BEP20 معتبر وارد کنید."},400);
  const id=crypto.randomUUID();
  await env.NEXORA_DB.prepare("INSERT INTO wallet_requests(id,member_id,request_type,amount,wallet_address,tx_hash) VALUES(?,?,?,?,?,?)").bind(id,u.id,type,amount,address||null,tx||null).run();
  return json({ok:true,id},201);
 } catch { return json({error:"ثبت درخواست ناموفق بود."},500); }
}
