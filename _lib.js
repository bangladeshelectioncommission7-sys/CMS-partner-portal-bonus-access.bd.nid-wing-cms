import { createClient } from "@supabase/supabase-js"; import bcrypt from "bcryptjs"; import { SignJWT, jwtVerify } from "jose";
export function json(res, status, data){ res.statusCode=status; res.setHeader("content-type","application/json; charset=utf-8"); res.end(JSON.stringify(data)); }
export function sb(){ return createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, { auth:{persistSession:false} }); }
function key(){ return new TextEncoder().encode(process.env.JWT_SECRET || ""); }
export async function hashPass(p){ const salt=await bcrypt.genSalt(10); return bcrypt.hash(p,salt); }
export async function verifyPass(p,h){ return bcrypt.compare(p,h); }
export async function setSession(res,payload){ const token=await new SignJWT(payload).setProtectedHeader({alg:"HS256"}).setIssuedAt().setExpirationTime("7d").sign(key()); res.setHeader("Set-Cookie", `cms_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`); }
export function clearSession(res){ res.setHeader("Set-Cookie","cms_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"); }
export async function getSession(req){ const cookie=req.headers.cookie||""; const m=cookie.match(/(?:^|; )cms_session=([^;]+)/); if(!m) return null; try{ const { payload } = await jwtVerify(m[1], key()); return payload; }catch{return null;} }
export async function body(req){ return new Promise(resolve=>{ let data=""; req.on("data",c=>data+=c); req.on("end",()=>{ try{ resolve(data?JSON.parse(data):{}); }catch{ resolve(null); } }); }); }