import {currentUser,json} from "../_auth.js";
export async function onRequestGet({request,env}) {
 const u=await currentUser(request,env);
 return u?json({user:{id:u.id,email:u.email,display_name:u.display_name,role:u.role}}):json({user:null},401);
}
