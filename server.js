require("dotenv").config();
const express = require("express");
const multer = require("multer");
const { createClient } = require("@supabase/supabase-js");
const crypto = require("crypto");
const path = require("path");
const { promisify } = require("util");
const scrypt = promisify(crypto.scrypt);

const app = express();
const PORT = process.env.PORT || 3000;
app.set("trust proxy", 1);
const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false }
});
const BUCKET = process.env.SUPABASE_BUCKET || "telegram-media";

app.use(express.json({ limit: "5mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.get("/", (_, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
// Public, lightweight endpoint for Render health checks and external keep-alive pings.
app.get("/healthz", (_req, res) => res.status(200).type("text/plain").send("ok"));


// Lightweight per-process throttling for public password endpoints.
const authAttempts = new Map();
function authRateLimit(req,res,next) {
  const key = `${req.ip}:${req.path}`;
  const now = Date.now();
  const state = authAttempts.get(key) || { count:0, resetAt:now+15*60*1000 };
  if(now > state.resetAt) { state.count=0; state.resetAt=now+15*60*1000; }
  state.count++;
  authAttempts.set(key,state);
  if(state.count > 12) return res.status(429).json({error:"Too many attempts. Please wait 15 minutes and try again."});
  if(authAttempts.size > 5000) for(const [k,v] of authAttempts) if(now > v.resetAt) authAttempts.delete(k);
  next();
}

async function makePasswordHash(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = await scrypt(password, salt, 64);
  return { salt, hash: hash.toString("hex") };
}
async function createSession(userId) {
  const token = crypto.randomBytes(32).toString("base64url");
  const token_hash = crypto.createHash("sha256").update(token).digest("hex");
  const expires_at = new Date(Date.now() + 30*86400000).toISOString();
  const { error } = await supabase.from("app_sessions").insert({ user_id:userId, token_hash, expires_at });
  if (error) throw error;
  return token;
}
app.post("/api/auth/register", authRateLimit, async (req,res) => {
  try {
    const phone=String(req.body.phone||"").replace(/\D/g,"");
    const password=String(req.body.password||"");
    if(!/^[6-9]\d{9}$/.test(phone)) return res.status(400).json({error:"Enter a valid 10-digit Indian mobile number."});
    if(password.length<8 || password.length>128) return res.status(400).json({error:"Password must be between 8 and 128 characters."});
    const {data:claim}=await supabase.from("legacy_workspace_claim").select("id").eq("id",1).maybeSingle();
    if(!claim) {
      const setupKey=String(req.body.setup_key||"");
      if(!process.env.OWNER_SETUP_KEY || setupKey!==process.env.OWNER_SETUP_KEY)
        return res.status(403).json({error:"Initial account setup key is required. Ask the app owner for the key."});
    }
    const h=await makePasswordHash(password);
    const {data:user,error}=await supabase.from("app_users").insert({phone,password_salt:h.salt,password_hash:h.hash}).select("id,phone,created_at").single();
    if(error) return res.status(error.code==="23505"?409:400).json({error:error.code==="23505"?"This mobile number is already registered. Please log in.":error.message});
    const {error:claimError}=await supabase.rpc("claim_legacy_workspace",{p_user_id:user.id});
    if(claimError) throw claimError;
    const token=await createSession(user.id);
    res.json({token,user});
  } catch(e){res.status(500).json({error:e.message||"Registration failed."});}
});
app.post("/api/auth/login", authRateLimit, async (req,res) => {
  try {
    const phone=String(req.body.phone||"").replace(/\D/g,""), password=String(req.body.password||"");
    if(!/^[6-9]\d{9}$/.test(phone)||!password||password.length>128) return res.status(400).json({error:"Enter your 10-digit mobile number and a valid password."});
    const {data:user,error}=await supabase.from("app_users").select("*").eq("phone",phone).single();
    if(error||!user) return res.status(401).json({error:"Mobile number or password is incorrect."});
    const h=await makePasswordHash(password,user.password_salt);
    if(!crypto.timingSafeEqual(Buffer.from(h.hash,"hex"),Buffer.from(user.password_hash,"hex"))) return res.status(401).json({error:"Mobile number or password is incorrect."});
    const token=await createSession(user.id);
    res.json({token,user:{id:user.id,phone:user.phone,created_at:user.created_at}});
  } catch(e){res.status(500).json({error:e.message||"Login failed."});}
});
app.post("/api/auth/logout", async (req,res) => {
  const token=String(req.headers.authorization||"").replace(/^Bearer\s+/i,"");
  if(token) await supabase.from("app_sessions").delete().eq("token_hash",crypto.createHash("sha256").update(token).digest("hex"));
  res.json({ok:true});
});

// Public tracking redirect: visitors are redirected to the destination after a click is logged.
app.get("/r/:code", async (req,res)=>{
 try {
  const link=await db("link_campaigns",supabase.from("link_campaigns").select("id,destination_url").eq("code",req.params.code).eq("active",true).single());
  const ua=String(req.get("user-agent")||"");
  const ip=String(req.headers["x-forwarded-for"]||req.socket.remoteAddress||"").split(",")[0].trim();
  const visitor_hash=crypto.createHash("sha256").update(`${ip}|${ua}|${process.env.TRACKING_SALT||"tm-link-tracker"}`).digest("hex");
  await supabase.from("link_clicks").insert({campaign_id:link.id,visitor_hash,user_agent:ua.slice(0,500)});
  return res.redirect(302,link.destination_url);
 } catch(e){ return res.status(404).send("Tracking link not found or inactive."); }
});
app.use("/api", async (req,res,next) => {
  if(req.path.startsWith("/auth/")) return next();
  try {
    const token=String(req.headers.authorization||"").replace(/^Bearer\s+/i,"");
    if(!token) return res.status(401).json({error:"Please log in to continue."});
    const hash=crypto.createHash("sha256").update(token).digest("hex");
    const {data:session,error}=await supabase.from("app_sessions").select("user_id").eq("token_hash",hash).gt("expires_at",new Date().toISOString()).single();
    if(error||!session) return res.status(401).json({error:"Your session expired. Please log in again."});
    req.user={id:session.user_id}; next();
  } catch(e){res.status(500).json({error:"Authentication check failed."});}
});
const upload = multer({storage:multer.memoryStorage(), limits:{fileSize:50*1024*1024}});
const fail = (res,error) => res.status(400).json({error:error.message || String(error)});
async function db(table, query) {
  const {data,error}=await query;
  if(error) throw error;
  return data;
}
async function telegram(channel, method, body) {
  const r=await fetch(`https://api.telegram.org/bot${channel.bot_token}/${method}`, body instanceof FormData
    ? {method:"POST",body}
    : {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const j=await r.json();
  if(!j.ok) throw new Error(j.description || "Telegram API error");
  return j.result;
}
async function controlTelegram(method, body) {
  const token=process.env.TELEGRAM_CONTROL_BOT_TOKEN;
  if(!token) throw new Error("Control bot is not configured.");
  const r=await fetch(`https://api.telegram.org/bot${token}/${method}`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const j=await r.json(); if(!j.ok) throw new Error(j.description||"Telegram control bot error"); return j.result;
}
async function handleControlUpdate(update) {
  const msg=update.message;
  if(msg?.text?.startsWith("/start ")) {
    const code=msg.text.trim().split(/\s+/)[1];
    if(msg.chat?.type!=="private") return controlTelegram("sendMessage",{chat_id:msg.chat.id,text:"Please connect me in a private chat."});
    const row=await db("telegram_control_codes",supabase.from("telegram_control_codes").select("owner_id,expires_at").eq("code",code).gt("expires_at",new Date().toISOString()).maybeSingle());
    if(!row) return controlTelegram("sendMessage",{chat_id:msg.chat.id,text:"This connection link is invalid or expired. Generate a new link from TeleManager Pro."});
    const {error}=await supabase.from("telegram_control_links").upsert({owner_id:row.owner_id,telegram_user_id:String(msg.from.id),chat_id:String(msg.chat.id),linked_at:new Date().toISOString()},{onConflict:"owner_id"});
    if(error) throw error;
    await supabase.from("telegram_control_codes").delete().eq("code",code);
    return controlTelegram("sendMessage",{chat_id:msg.chat.id,text:"✅ TeleManager Pro connected! I will alert you before each scheduled post. Use STOP to hold that post, then RESUME to send it immediately."});
  }
  const q=update.callback_query;
  if(q?.data && /^(stop|resume):[0-9a-f-]{36}$/i.test(q.data)) {
    const [action,id]=q.data.split(":");
    // Acknowledge the tap before any database work so Telegram responds immediately.
    await controlTelegram("answerCallbackQuery",{callback_query_id:q.id,text:action==="stop"?"Stopping this post…":"Sending this post now…"});
    const chat_id=q.message.chat.id,message_id=q.message.message_id;
    // Show immediate feedback while the database operation is running.
    await controlTelegram("editMessageText",{chat_id,message_id,text:action==="stop"?"⏳ STOPPING POST…":"⏳ RESUMING POST — SENDING NOW…"});
    // These independent lookups run concurrently to avoid two serial database round trips.
    const [linked,post]=await Promise.all([
      db("telegram_control_links",supabase.from("telegram_control_links").select("owner_id").eq("telegram_user_id",String(q.from.id)).maybeSingle()),
      db("posts",supabase.from("posts").select("id,status,delivery_paused,owner_id").eq("id",id).maybeSingle())
    ]);
    if(!linked || !post || post.owner_id!==linked.owner_id || post.status!=="scheduled") {
      return controlTelegram("editMessageText",{chat_id,message_id,text:"⚠️ This post is no longer waiting to be sent. Please use STOP from the alert before its scheduled time."});
    }
    if(action==="stop") {
      const {data,error}=await supabase.from("posts").update({delivery_paused:true,updated_at:new Date().toISOString()}).eq("id",id).eq("owner_id",linked.owner_id).eq("status","scheduled").select("id").maybeSingle();
      if(error) throw error;
      if(!data) return controlTelegram("editMessageText",{chat_id,message_id,text:"⚠️ This post has already started sending and can no longer be stopped."});
      return controlTelegram("editMessageText",{chat_id,message_id,text:"⏸️ POST STOPPED\n\nThis scheduled post is on hold. Press RESUME when you are ready to send it.",reply_markup:{inline_keyboard:[[{text:"▶️ RESUME — SEND NOW",callback_data:"resume:"+id}]]}});
    }
    if(!post.delivery_paused) return controlTelegram("editMessageText",{chat_id,message_id,text:"This post is not on hold anymore."});
    const {data,error}=await supabase.from("posts").update({delivery_paused:false,scheduled_at:new Date().toISOString(),status:"scheduled",processing_started_at:null,error:null,updated_at:new Date().toISOString()}).eq("id",id).eq("owner_id",linked.owner_id).eq("delivery_paused",true).select("id").maybeSingle();
    if(error) throw error;
    if(!data) return controlTelegram("editMessageText",{chat_id,message_id,text:"This post is not on hold anymore."});
    await tick();
    return controlTelegram("editMessageText",{chat_id,message_id,text:"▶️ POST RESUMED\n\nThe post has been released for immediate delivery."});
  }
}
async function alertUpcomingPosts() {
  if(!process.env.TELEGRAM_CONTROL_BOT_TOKEN) return;
  const now=Date.now(), horizon=new Date(now+60000).toISOString();
  const rows=await db("posts",supabase.from("posts").select("id,owner_id,message,scheduled_at,channel_id").eq("status","scheduled").eq("delivery_paused",false).is("control_alerted_at",null).lte("scheduled_at",horizon).gt("scheduled_at",new Date(now-15000).toISOString()).limit(30));
  for(const p of rows) {
    const link=await db("telegram_control_links",supabase.from("telegram_control_links").select("chat_id").eq("owner_id",p.owner_id).maybeSingle());
    if(!link) continue;
    const when=new Date(p.scheduled_at).toLocaleString("en-IN",{timeZone:"Asia/Kolkata",dateStyle:"medium",timeStyle:"short"});
    const preview=String(p.message||"Media post").slice(0,700);
    try {
      await controlTelegram("sendMessage",{chat_id:link.chat_id,text:"⏰ UPCOMING SCHEDULED POST\n\nTime: "+when+" (IST)\n\n"+preview+"\n\nIf you need to chat manually, press STOP before it sends.",reply_markup:{inline_keyboard:[[{text:"⏸️ STOP THIS POST",callback_data:"stop:"+p.id}]]}});
      await supabase.from("posts").update({control_alerted_at:new Date().toISOString()}).eq("id",p.id).is("control_alerted_at",null);
    } catch(e) { console.error("Upcoming post alert:",e.message); }
  }
}

async function getChannel(id, ownerId) {
  return db("channels",supabase.from("channels").select("*").eq("id",id).eq("owner_id",ownerId).single());
}
async function assertOwnedChannel(channelId, ownerId) {
  const {data,error}=await supabase.from("channels").select("id").eq("id",channelId).eq("owner_id",ownerId).single();
  if(error || !data) throw new Error("Selected channel is not available in your account.");
}
async function uploadMedia(file, ownerId) {
  const ext=path.extname(file.originalname).toLowerCase() || (file.mimetype==="image/gif"?".gif":".jpg");
  const key=`${ownerId}/${Date.now()}-${crypto.randomBytes(5).toString("hex")}${ext}`;
  const {error}=await supabase.storage.from(BUCKET).upload(key,file.buffer,{contentType:file.mimetype,upsert:false});
  if(error) throw error;
  const {data}=supabase.storage.from(BUCKET).getPublicUrl(key);
  const asset=await db("media_assets",supabase.from("media_assets").insert({name:file.originalname,mime:file.mimetype,size_bytes:file.size,storage_key:key,url:data.publicUrl,owner_id:ownerId}).select("id").single());
  return {id:asset.id,url:data.publicUrl,key,storage_key:key,mime:file.mimetype,name:file.originalname,size_bytes:file.size};
}
app.get("/api/health",(_,res)=>res.json({ok:true,storage:"supabase"}));
app.get("/api/links",async(req,res)=>{
 try {
  const links=await db("link_campaigns",supabase.from("link_campaigns").select("*").eq("owner_id",req.user.id).order("created_at",{ascending:false}));
  const ids=links.map(x=>x.id); let clicks=[];
  if(ids.length) clicks=await db("link_clicks",supabase.from("link_clicks").select("campaign_id,visitor_hash").in("campaign_id",ids));
  const result=links.map(x=>{const rows=clicks.filter(c=>c.campaign_id===x.id);return {...x,total_clicks:rows.length,unique_clicks:new Set(rows.map(c=>c.visitor_hash)).size};});
  res.json(result);
 } catch(e){fail(res,e);}
});
app.post("/api/links",async(req,res)=>{
 try {
  const title=String(req.body.title||"").trim(), destination=String(req.body.destination_url||"").trim();
  if(!title||!destination) throw Error("Campaign name and destination URL are required.");
  let u; try{u=new URL(destination)}catch{throw Error("Enter a valid destination URL.");}
  if(!["http:","https:"].includes(u.protocol)) throw Error("Only http and https links are supported.");
  const code=crypto.randomBytes(5).toString("base64url");
  const row=await db("link_campaigns",supabase.from("link_campaigns").insert({title,destination_url:u.toString(),code,owner_id:req.user.id}).select("*").single());
  res.json({...row,tracking_url:`${req.protocol}://${req.get("host")}/r/${code}`,total_clicks:0,unique_clicks:0});
 } catch(e){fail(res,e);}
});
app.delete("/api/links/:id",async(req,res)=>{
 try{await db("link_campaigns",supabase.from("link_campaigns").delete().eq("id",req.params.id).eq("owner_id",req.user.id));res.json({ok:true});}catch(e){fail(res,e);}
});
async function geminiCaptionRequest(model, prompt) {
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(process.env.GEMINI_API_KEY)}`;
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      contents: [{ parts: [{ text: prompt }] }],
      generationConfig: { temperature: 0.8 }
    })
  });
  let data = {};
  try { data = await response.json(); } catch (_) {}
  if (!response.ok) {
    const error = new Error(data.error?.message || `Gemini request failed (${response.status}).`);
    error.status = response.status;
    error.googleStatus = data.error?.status || "";
    throw error;
  }
  const generated = (data.candidates?.[0]?.content?.parts || []).map(p => p.text || "").join("\n");
  if (!generated.trim()) throw new Error("Gemini returned an empty response. Please try again.");
  return generated;
}

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

app.post("/api/captions/generate", async (req, res) => {
  const { topic, language = "English", tone = "Attractive", keywords = "" } = req.body;
  if (!String(topic || "").trim()) return res.status(400).json({ error: "Enter a topic or describe the post first." });
  if (!process.env.GEMINI_API_KEY) return res.status(400).json({ error: "AI Caption Generator needs GEMINI_API_KEY. Add your Google AI Studio key in Render Environment Variables." });

  const prompt = `Write 3 ready-to-post Telegram captions in ${language}. Tone: ${tone}. Topic/context: ${topic}. Keywords: ${keywords}. Keep each caption distinct, concise, engaging, and truthful. Do not invent offers, guarantees, or facts. Include suitable emojis and a few relevant hashtags. Return only the 3 captions, separated by a line containing --- .`;
  const primary = (process.env.GEMINI_MODEL || "gemini-3.8-flash").trim();
  // Flash-Lite models are fallback choices for temporary overload or model-specific limits.
  const models = [...new Set([primary, "gemini-3.5-flash-lite", "gemini-3.1-flash-lite"])];
  let lastError;

  for (const model of models) {
    // Retry a temporarily overloaded model twice with exponential backoff.
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const generated = await geminiCaptionRequest(model, prompt);
        const captions = generated.split(/\n\s*---\s*\n/).map(x => x.trim()).filter(Boolean);
        if (!captions.length) throw new Error("Gemini returned no captions. Please try again.");
        return res.json({ captions, modelUsed: model });
      } catch (error) {
        lastError = error;
        const status = Number(error.status || 0);
        const message = String(error.message || "");
        const isTemporary = [500, 502, 503, 504].includes(status) || /high demand|overloaded|temporarily unavailable|try again later/i.test(message);
        const canFallback = isTemporary || status === 429 || status === 404 || status === 400;
        if (isTemporary && attempt < 2) {
          await wait(attempt === 0 ? 1800 : 3600);
          continue;
        }
        if (canFallback) break;
        const safeMessage = status === 403 || status === 401
          ? "Gemini API key or project permission issue. Check the GEMINI_API_KEY in Render."
          : message;
        return res.status(status >= 400 && status < 600 ? status : 502).json({ error: safeMessage });
      }
    }
  }

  const finalMessage = lastError?.status === 429
    ? "Gemini free-tier request limit is reached for the available models. Wait a little and try again; retries cannot bypass Google's quota limits."
    : "Gemini models are temporarily busy or unavailable. The app tried automatic retries and backup models. Please wait a minute and try again.";
  return res.status(lastError?.status === 429 ? 429 : 503).json({ error: finalMessage });
});

app.get("/api/bootstrap",async(req,res)=>{
 try {
  const [channels,posts,templates]=await Promise.all([
   db("channels",supabase.from("channels").select("id,name,chat_id,created_at").eq("owner_id",req.user.id).order("created_at",{ascending:true})),
   db("posts",supabase.from("posts").select("*").eq("owner_id",req.user.id).order("scheduled_at",{ascending:true}).limit(500)),
   db("templates",supabase.from("templates").select("*").eq("owner_id",req.user.id).order("created_at",{ascending:false}))
  ]);
  res.json({channels,posts,templates});
 } catch(e){fail(res,e);}
});
app.post("/api/channels",async(req,res)=>{
 try {
  const {name,chat_id,bot_token}=req.body;
  if(!name||!chat_id||!bot_token) throw Error("Channel name, Channel ID and Bot Token are required.");
  const ch=await db("channels",supabase.from("channels").insert({name,chat_id,bot_token,owner_id:req.user.id}).select("id,name,chat_id,created_at").single());
  // Validate credentials and channel access before returning success.
  const check=await fetch(`https://api.telegram.org/bot${bot_token}/getMe`).then(r=>r.json());
  if(!check.ok) { await supabase.from("channels").delete().eq("id",ch.id).eq("owner_id",req.user.id); throw Error("Telegram Bot Token is invalid."); }
  res.json(ch);
 } catch(e){fail(res,e);}
});
app.delete("/api/channels/:id",async(req,res)=>{
 try { await db("channels",supabase.from("channels").delete().eq("id",req.params.id).eq("owner_id",req.user.id)); res.json({ok:true}); } catch(e){fail(res,e);}
});
app.post("/api/upload",upload.single("media"),async(req,res)=>{
 try {
  if(!req.file) throw Error("Choose a photo or GIF.");
  const isImage = req.file.mimetype.startsWith("image/") || /\.(png|jpe?g|webp|gif)$/i.test(req.file.originalname);
  const isVideo = req.file.mimetype.startsWith("video/") || /\.(mp4|mov|m4v)$/i.test(req.file.originalname);
  if(!isImage && !isVideo) throw Error("Upload a photo, GIF or video (MP4 recommended).");
  res.json(await uploadMedia(req.file,req.user.id));
 } catch(e){fail(res,e);}
});
app.get("/api/media",async(req,res)=>{
 try{const rows=await db("media_assets",supabase.from("media_assets").select("id,name,mime,size_bytes,url,storage_key,created_at").eq("owner_id",req.user.id).order("created_at",{ascending:false}).limit(500));res.json(rows);}
 catch(e){fail(res,e);}
});
app.post("/api/media/upload",upload.array("media",20),async(req,res)=>{
 try{if(!req.files?.length)throw Error("Choose at least one photo, GIF or video.");const out=[];for(const file of req.files){const image=file.mimetype.startsWith("image/")||/\.(png|jpe?g|webp|gif|bmp|avif)$/i.test(file.originalname);const video=file.mimetype.startsWith("video/")||/\.(mp4|mov|m4v)$/i.test(file.originalname);if(!image&&!video)throw Error(`Unsupported media: ${file.originalname}`);out.push(await uploadMedia(file,req.user.id));}res.json(out);}
 catch(e){fail(res,e);}
});
app.delete("/api/media/:id",async(req,res)=>{
 try{const asset=await db("media_assets",supabase.from("media_assets").select("id,storage_key").eq("id",req.params.id).eq("owner_id",req.user.id).single());const {error:storageError}=await supabase.storage.from(BUCKET).remove([asset.storage_key]);if(storageError)throw storageError;await db("media_assets",supabase.from("media_assets").delete().eq("id",asset.id).eq("owner_id",req.user.id));res.json({ok:true});}
 catch(e){fail(res,e);}
});
app.post("/api/posts/bulk",async(req,res)=>{
 try {
  const rows=(req.body.posts||[]).map(p=>({
   owner_id:req.user.id, channel_id:p.channel_id, message:p.message||"", media_url:p.media_url||null,
   media_key:p.media_key||null, media_type:p.media_type||"none",
   scheduled_at:p.scheduled_at, status:p.status||"scheduled",
   repeat_rule:p.repeat_rule||"none", repeat_days:p.repeat_days||[],
   template_id:p.template_id||null
  }));
  if(!rows.length) throw Error("Add at least one post.");
  await Promise.all(rows.map(p=>assertOwnedChannel(p.channel_id,req.user.id)));
  if(rows.some(p=>!p.channel_id || !p.scheduled_at || (!p.message && !p.media_url))) throw Error("Every post needs a channel, schedule time and message or media.");
  const now=Date.now();
  if(rows.some(p=>!Number.isFinite(Date.parse(p.scheduled_at)) || Date.parse(p.scheduled_at)<now+10000)) throw Error("Every bulk schedule time must be at least 10 seconds in the future. Check the dates, times and timezone.");
  const uniqueRows=[],seen=new Set();
  for(const p of rows){
   const signature=JSON.stringify([p.channel_id,p.scheduled_at,p.message,p.status]);
   if(seen.has(signature))continue;
   seen.add(signature);
   const found=await db("posts",supabase.from("posts").select("id").eq("owner_id",req.user.id).eq("channel_id",p.channel_id).eq("scheduled_at",p.scheduled_at).eq("message",p.message).eq("status",p.status).limit(1));
   if(!found.length)uniqueRows.push(p);
  }
  if(!uniqueRows.length){res.json({inserted:0,duplicates:rows.length,posts:[]});return;}
  const data=await db("posts",supabase.from("posts").insert(uniqueRows).select("*"));
  res.json({inserted:data.length,duplicates:rows.length-data.length,posts:data});
 } catch(e){fail(res,e);}
});
app.post("/api/posts",async(req,res)=>{
 try {
  const p=req.body;
  if(p.channel_id) await assertOwnedChannel(p.channel_id,req.user.id);
  if(!p.channel_id || !p.scheduled_at || (!p.message&&!p.media_url)) throw Error("Channel, schedule time and message or media are required.");
  const scheduledMs=Date.parse(p.scheduled_at);
  if(!Number.isFinite(scheduledMs)) throw Error("Invalid schedule date/time. Please select the date and time again.");
  if((p.status||"scheduled")==="scheduled" && scheduledMs < Date.now()+10000) throw Error("The selected schedule time must be at least 10 seconds in the future. Please check your date, time and timezone.");
  const duplicate=await db("posts",supabase.from("posts").select("*").eq("owner_id",req.user.id).eq("channel_id",p.channel_id).eq("scheduled_at",p.scheduled_at).eq("message",p.message||"").eq("status",p.status||"scheduled").limit(1));
  if(duplicate.length){res.json({...duplicate[0],duplicate:true});return;}
  const row=await db("posts",supabase.from("posts").insert({
   owner_id:req.user.id,channel_id:p.channel_id,message:p.message||"",media_url:p.media_url||null,media_key:p.media_key||null,
   media_type:p.media_type||"none",scheduled_at:p.scheduled_at,status:p.status||"scheduled",
   repeat_rule:p.repeat_rule||"none",repeat_days:p.repeat_days||[]
  }).select("*").single());
  res.json(row);
 } catch(e){fail(res,e);}
});
app.patch("/api/posts/:id",async(req,res)=>{
 try {
  const allowed=["channel_id","message","media_url","media_key","media_type","scheduled_at","status","repeat_rule","repeat_days"];
  const patch={updated_at:new Date().toISOString()};
  if(req.body.channel_id) await assertOwnedChannel(req.body.channel_id,req.user.id);
  for(const k of allowed) if(req.body[k]!==undefined) patch[k]=req.body[k];
  if(req.body.scheduled_at!==undefined){patch.control_alerted_at=null;patch.delivery_paused=false;}
  const row=await db("posts",supabase.from("posts").update(patch).eq("id",req.params.id).eq("owner_id",req.user.id).select("*").single());
  res.json(row);
 } catch(e){fail(res,e);}
});
app.delete("/api/posts/:id",async(req,res)=>{
 try { await db("posts",supabase.from("posts").delete().eq("id",req.params.id).eq("owner_id",req.user.id)); res.json({ok:true}); } catch(e){fail(res,e);}
});
app.post("/api/posts/:id/retry",async(req,res)=>{
 try {
  const row=await db("posts",supabase.from("posts").update({status:"scheduled",error:null,retry_count:0,next_retry_at:null,delivery_paused:false,control_alerted_at:null,scheduled_at:new Date().toISOString(),updated_at:new Date().toISOString()}).eq("id",req.params.id).eq("owner_id",req.user.id).select("*").single());
  res.json(row);
 } catch(e){fail(res,e);}
});
app.post("/api/control/telegram-link",async(req,res)=>{
 try {
  if(!process.env.TELEGRAM_CONTROL_BOT_TOKEN) throw Error("Set TELEGRAM_CONTROL_BOT_TOKEN in Render first.");
  const code=crypto.randomBytes(18).toString("hex");
  await db("telegram_control_codes",supabase.from("telegram_control_codes").insert({code,owner_id:req.user.id,expires_at:new Date(Date.now()+10*60*1000).toISOString()}));
  const me=await controlTelegram("getMe",{});
  res.json({url:`https://t.me/${me.username}?start=${code}`,expires_in_minutes:10});
 } catch(e){fail(res,e);}
});
app.post("/api/control/pause",async(req,res)=>{
 try { await db("settings",supabase.from("settings").upsert({key:"paused:"+req.user.id,value:req.body.paused?"true":"false"})); res.json({ok:true,paused:!!req.body.paused}); } catch(e){fail(res,e);}
});
app.post("/api/templates",async(req,res)=>{
 try {
  const {name,message,media_url,media_key,media_type}=req.body;
  if(!name) throw Error("Template name is required.");
  const row=await db("templates",supabase.from("templates").insert({name,message:message||"",media_url:media_url||null,media_key:media_key||null,media_type:media_type||"none",owner_id:req.user.id}).select("*").single());
  res.json(row);
 } catch(e){fail(res,e);}
});
app.delete("/api/templates/:id",async(req,res)=>{
 try { await db("templates",supabase.from("templates").delete().eq("id",req.params.id).eq("owner_id",req.user.id)); res.json({ok:true}); } catch(e){fail(res,e);}
});
app.get("/api/backup",async(req,res)=>{
 try {
  const [channels,posts,templates,settings]=await Promise.all([
   db("channels",supabase.from("channels").select("id,name,chat_id,created_at").eq("owner_id",req.user.id)), 
   db("posts",supabase.from("posts").select("*").eq("owner_id",req.user.id)),
   db("templates",supabase.from("templates").select("*").eq("owner_id",req.user.id)),
   db("settings",supabase.from("settings").select("*").like("key","paused:"+req.user.id))
  ]);
  res.setHeader("Content-Disposition",`attachment; filename="telegram-backup-${new Date().toISOString().slice(0,10)}.json"`);
  res.json({version:1,created_at:new Date().toISOString(),channels,posts,templates,settings});
 } catch(e){fail(res,e);}
});
app.post("/api/backup/restore",async(req,res)=>{
 try {
  const b=req.body;
  if(!b || !Array.isArray(b.posts) || !Array.isArray(b.templates)) throw Error("Invalid backup file.");
  if(b.posts.length>5000 || b.templates.length>1000) throw Error("Backup contains too many records.");
  // Restore only whitelisted fields and reject posts linked to another account's channel.
  const postRows=b.posts.map(p=>({
   owner_id:req.user.id,channel_id:p.channel_id,message:String(p.message||""),media_url:p.media_url||null,
   media_key:p.media_key||null,media_type:p.media_type||"none",scheduled_at:p.scheduled_at,
   status:["draft","scheduled","sent","failed"].includes(p.status)?p.status:"draft",
   repeat_rule:["none","daily","weekly"].includes(p.repeat_rule)?p.repeat_rule:"none",
   repeat_days:Array.isArray(p.repeat_days)?p.repeat_days:[],template_id:null
  }));
  await Promise.all(postRows.map(p=>{
   if(!p.channel_id) throw Error("Backup post is missing its channel.");
   return assertOwnedChannel(p.channel_id,req.user.id);
  }));
  const templateRows=b.templates.map(t=>({owner_id:req.user.id,name:String(t.name||"").slice(0,200),message:String(t.message||""),media_url:t.media_url||null,media_key:t.media_key||null,media_type:t.media_type||"none"}));
  if(templateRows.some(t=>!t.name)) throw Error("Backup contains a template without a name.");
  if(postRows.length) await db("posts",supabase.from("posts").insert(postRows));
  if(templateRows.length) await db("templates",supabase.from("templates").insert(templateRows));
  res.json({ok:true});
 } catch(e){fail(res,e);}
});

// Database-backed scheduler. Supabase atomically claims due rows so restarts or
// overlapping ticks do not normally send the same scheduled post twice.
let busy=false;
async function tick(){
 if(busy) return; busy=true;
 try {
  const now=new Date();
  // Recover jobs left in processing if the process died during a send.
  // A long in-flight send could theoretically be retried; Telegram does not
  // provide an idempotency key for sendMessage/sendMediaGroup.
  const staleBefore=new Date(Date.now()-5*60*1000).toISOString();
  const {error:recoverError}=await supabase.from("posts")
   .update({status:"scheduled",processing_started_at:null,next_retry_at:new Date(Date.now()+60000).toISOString(),error:"Recovered after an interrupted scheduler run. Will retry automatically.",updated_at:now.toISOString()})
   .eq("status","processing").lt("processing_started_at",staleBefore);
  if(recoverError) throw recoverError;

  // claim_due_posts() is an atomic Postgres function installed by the SQL migration.
  await alertUpcomingPosts();
  const due=await db("posts",supabase.rpc("claim_due_posts",{p_now:now.toISOString(),p_limit:10}));
  for(const p of due){
   try {
    const paused=await db("settings",supabase.from("settings").select("value").eq("key","paused:"+p.owner_id).maybeSingle());
    if(paused?.value==="true"){await supabase.from("posts").update({status:"scheduled",processing_started_at:null}).eq("id",p.id);continue;}
    const ch=await getChannel(p.channel_id,p.owner_id);
    let result;
    if(p.media_url){
     let mediaUrls=null;try{const parsed=JSON.parse(p.media_url);if(Array.isArray(parsed))mediaUrls=parsed;}catch(_){}
     if(String(p.media_type||'')==='album' && mediaUrls){
      if(mediaUrls.length<2 || mediaUrls.length>10) throw new Error('Telegram photo albums need 2 to 10 photos.');
      const album=[];const form=new FormData();form.append('chat_id',ch.chat_id);
      for(let i=0;i<mediaUrls.length;i++){
       const u=mediaUrls[i];const rr=await fetch(u);if(!rr.ok)throw new Error('Could not download photo '+(i+1)+' from cloud storage.');
       const blob=await rr.blob();if(!blob.type.startsWith('image/'))throw new Error('Album contains a non-image file.');
       const name=(u.split('/').pop()||`photo-${i+1}.jpg`).split('?')[0];const attach=`photo${i}`;
       form.append(attach,blob,name);const item={type:'photo',media:`attach://${attach}`};if(i===0&&p.message)item.caption=p.message;album.push(item);
      }
      form.append('media',JSON.stringify(album));result=await telegram(ch,'sendMediaGroup',form);
     } else {
      const form=new FormData();
      form.append("chat_id",ch.chat_id);
      if(p.message) form.append("caption",p.message);
      const mediaResponse=await fetch(p.media_url);
      if(!mediaResponse.ok) throw new Error("Could not download media from cloud storage.");
      const mediaBlob=await mediaResponse.blob();
      const mediaName=(p.media_url.split("/").pop()||"media").split("?")[0];
      const mediaType=String(p.media_type||"").toLowerCase();
      const isGif=mediaType==="gif" || /\.gif(\?|$)/i.test(p.media_url) || mediaResponse.headers.get("content-type")==="image/gif";
      const isVideo=mediaType==="video" || mediaBlob.type.startsWith("video/") || /\.(mp4|mov|m4v)(\?|$)/i.test(p.media_url);
      if(isVideo){
       form.append("video",mediaBlob,mediaName.endsWith(".mp4")||mediaName.endsWith(".mov")||mediaName.endsWith(".m4v")?mediaName:`${mediaName}.mp4`);
       result=await telegram(ch,"sendVideo",form);
      } else if(isGif){
       form.append("animation",mediaBlob,mediaName.endsWith(".gif")?mediaName:`${mediaName}.gif`);
       result=await telegram(ch,"sendAnimation",form);
      } else {
       form.append("photo",mediaBlob,mediaName);
       result=await telegram(ch,"sendPhoto",form);
      }
     }
    } else {
     result=await telegram(ch,"sendMessage",{chat_id:ch.chat_id,text:p.message});
    }
    const sentAt=new Date().toISOString();
    const messageId=Array.isArray(result)?result[0]?.message_id:result.message_id;
    if(p.repeat_rule==="daily" || p.repeat_rule==="weekly"){
     const next=new Date(p.scheduled_at);
     do { next.setUTCDate(next.getUTCDate()+1); }
     while(p.repeat_rule==="weekly" && p.repeat_days?.length && !p.repeat_days.includes(String(next.getUTCDay())));
     const {error}=await supabase.from("posts").update({scheduled_at:next.toISOString(),last_sent_at:sentAt,last_message_id:messageId,status:"scheduled",delivery_paused:false,control_alerted_at:null,error:null,retry_count:0,next_retry_at:null,processing_started_at:null,updated_at:sentAt}).eq("id",p.id);
     if(error) throw error;
    } else {
     const {error}=await supabase.from("posts").update({status:"sent",sent_at:sentAt,last_message_id:messageId,error:null,retry_count:0,next_retry_at:null,processing_started_at:null,updated_at:sentAt}).eq("id",p.id);
     if(error) throw error;
    }
   } catch(e) {
    const attempts=Number(p.retry_count||0)+1;
    const failedAt=new Date();
    const permanent=/bot was blocked|chat not found|not enough rights|administrator rights|chat_write_forbidden|bot_kicked/i.test(String(e.message||""));
    const exhausted=permanent || attempts>=3;
    const retryDelayMs=[60000,180000,600000][Math.min(attempts-1,2)];
    const retryAt=new Date(failedAt.getTime()+retryDelayMs).toISOString();
    const update={
     status:exhausted?"failed":"scheduled",
     retry_count:attempts,
     next_retry_at:exhausted?null:retryAt,
     error:(exhausted?"Delivery failed after "+attempts+" attempt(s): ":"Temporary delivery error. Automatic retry "+attempts+"/3 at "+retryAt+": ")+String(e.message||"Unknown error").slice(0,1500),
     processing_started_at:null,
     updated_at:failedAt.toISOString()
    };
    const {error:retrySaveError}=await supabase.from("posts").update(update).eq("id",p.id);
    if(retrySaveError) console.error("Could not save retry state for post "+p.id+":",retrySaveError.message);
    else if(exhausted && process.env.TELEGRAM_CONTROL_BOT_TOKEN) {
     try {
      const link=await db("telegram_control_links",supabase.from("telegram_control_links").select("chat_id").eq("owner_id",p.owner_id).maybeSingle());
      if(link) await controlTelegram("sendMessage",{chat_id:link.chat_id,text:"SCHEDULED POST FAILED\n\nPost ID: "+p.id+"\nAttempts: "+attempts+"\nError: "+String(e.message||"Unknown error").slice(0,700)+"\n\nPlease check the channel bot permissions and connection."});
     } catch(alertError) { console.error("Retry failure alert:",alertError.message); }
    }
   }
  }
 } catch(e){ console.error("Scheduler error:",e.message); }
 finally {busy=false;}
}
// Run once at boot, then poll frequently. The DB, not process memory, is the source of truth.
tick();
setInterval(tick,5000);
app.post("/telegram-control-webhook",(req,res)=>{
 res.sendStatus(200);
 handleControlUpdate(req.body).catch(e=>console.error("Control bot webhook:",e.message));
});
app.listen(PORT,async()=>{
 console.log(`Telegram Management Pro running on ${PORT}`);
 if(process.env.TELEGRAM_CONTROL_BOT_TOKEN && process.env.RENDER_EXTERNAL_URL){
  try{
   await controlTelegram("setWebhook",{url:process.env.RENDER_EXTERNAL_URL.replace(/\/$/,"")+"/telegram-control-webhook",allowed_updates:["message","callback_query"]});
   console.log("Telegram control bot webhook enabled");
  }catch(e){console.error("Control bot webhook setup failed:",e.message);}
 }
});
