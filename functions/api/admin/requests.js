import {currentUser,json} from "../_auth.js";
export async function onRequestGet({request,env}) {
 const u=await currentUser(request,env); if(!u || u.role!=="admin") return json({error:"دسترسی مدیر لازم است."},403);
 const rows=await env.NEXORA_DB.prepare("SELECT w.id,w.member_id,m.email,w.request_type,w.amount,w.wallet_address,w.tx_hash,w.status,w.review_note,w.created_at FROM wallet_requests w JOIN members m ON m.id=w.member_id ORDER BY w.created_at DESC LIMIT 200").all();
 return json({requests:rows.results||[]});
}
