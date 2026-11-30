require("dotenv").config();
const express = require("express");
const multer = require("multer");
const { createClient } = require("@supabase/supabase-js");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false }
});
const BUCKET = process.env.SUPABASE_BUCKET || "telegram-media";
const ADMIN_PIN = process.env.ADMIN_PIN || "";
app.use(express.json({ limit: "5mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.get("/", (_, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

function auth(req,res,next) {
  if (!ADMIN_PIN) return next();
  const pin = req.headers["x-admin-pin"];
  if (pin !== ADMIN_PIN) return res.status(401).json({error:"Admin PIN is incorrect."});
  next();
}
app.use("/api", auth);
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
async function getChannel(id) {
  return db("channels",supabase.from("channels").select("*").eq("id",id).single());
}
async function uploadMedia(file) {
  const ext=path.extname(file.originalname).toLowerCase() || (file.mimetype==="image/gif"?".gif":".jpg");
  const key=`${Date.now()}-${crypto.randomBytes(5).toString("hex")}${ext}`;
  const {error}=await supabase.storage.from(BUCKET).upload(key,file.buffer,{contentType:file.mimetype,upsert:false});
  if(error) throw error;
  const {data}=supabase.storage.from(BUCKET).getPublicUrl(key);
  return {url:data.publicUrl,key,mime:file.mimetype,name:file.originalname};
}
app.get("/api/health",(_,res)=>res.json({ok:true,storage:"supabase"}));
app.get("/api/bootstrap",async(_,res)=>{
 try {
  const [channels,posts,templates]=await Promise.all([
   db("channels",supabase.from("channels").select("id,name,chat_id,created_at").order("created_at",{ascending:true})),
   db("posts",supabase.from("posts").select("*").order("scheduled_at",{ascending:true}).limit(500)),
   db("templates",supabase.from("templates").select("*").order("created_at",{ascending:false}))
  ]);
  res.json({channels,posts,templates});
 } catch(e){fail(res,e);}
});
app.post("/api/channels",async(req,res)=>{
 try {
  const {name,chat_id,bot_token}=req.body;
  if(!name||!chat_id||!bot_token) throw Error("Channel name, Channel ID and Bot Token are required.");
  const ch=await db("channels",supabase.from("channels").insert({name,chat_id,bot_token}).select("id,name,chat_id,created_at").single());
  // Validate credentials and channel access before returning success.
  const check=await fetch(`https://api.telegram.org/bot${bot_token}/getMe`).then(r=>r.json());
  if(!check.ok) { await supabase.from("channels").delete().eq("id",ch.id); throw Error("Telegram Bot Token is invalid."); }
  res.json(ch);
 } catch(e){fail(res,e);}
});
app.delete("/api/channels/:id",async(req,res)=>{
 try { await db("channels",supabase.from("channels").delete().eq("id",req.params.id)); res.json({ok:true}); } catch(e){fail(res,e);}
});
app.post("/api/upload",upload.single("media"),async(req,res)=>{
 try {
  if(!req.file) throw Error("Choose a photo or GIF.");
  const isImage = req.file.mimetype.startsWith("image/") || /\.(png|jpe?g|webp|gif)$/i.test(req.file.originalname);
  const isVideo = req.file.mimetype.startsWith("video/") || /\.(mp4|mov|m4v)$/i.test(req.file.originalname);
  if(!isImage && !isVideo) throw Error("Upload a photo, GIF or video (MP4 recommended).");
  res.json(await uploadMedia(req.file));
 } catch(e){fail(res,e);}
});
app.post("/api/posts/bulk",async(req,res)=>{
 try {
  const rows=(req.body.posts||[]).map(p=>({
   channel_id:p.channel_id, message:p.message||"", media_url:p.media_url||null,
   media_key:p.media_key||null, media_type:p.media_type||"none",
   scheduled_at:p.scheduled_at, status:p.status||"scheduled",
   repeat_rule:p.repeat_rule||"none", repeat_days:p.repeat_days||[],
   template_id:p.template_id||null
  }));
  if(!rows.length) throw Error("Add at least one post.");
  if(rows.some(p=>!p.channel_id || !p.scheduled_at || (!p.message && !p.media_url))) throw Error("Every post needs a channel, schedule time and message or media.");
  const now=Date.now();
  if(rows.some(p=>!Number.isFinite(Date.parse(p.scheduled_at)) || Date.parse(p.scheduled_at)<now+10000)) throw Error("Every bulk schedule time must be at least 10 seconds in the future. Check the dates, times and timezone.");
  const data=await db("posts",supabase.from("posts").insert(rows).select("*"));
  res.json({inserted:data.length,posts:data});
 } catch(e){fail(res,e);}
});
app.post("/api/posts",async(req,res)=>{
 try {
  const p=req.body;
  if(!p.channel_id || !p.scheduled_at || (!p.message&&!p.media_url)) throw Error("Channel, schedule time and message or media are required.");
  const scheduledMs=Date.parse(p.scheduled_at);
  if(!Number.isFinite(scheduledMs)) throw Error("Invalid schedule date/time. Please select the date and time again.");
  if((p.status||"scheduled")==="scheduled" && scheduledMs < Date.now()+10000) throw Error("The selected schedule time must be at least 10 seconds in the future. Please check your date, time and timezone.");
  const row=await db("posts",supabase.from("posts").insert({
   channel_id:p.channel_id,message:p.message||"",media_url:p.media_url||null,media_key:p.media_key||null,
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
  for(const k of allowed) if(req.body[k]!==undefined) patch[k]=req.body[k];
  const row=await db("posts",supabase.from("posts").update(patch).eq("id",req.params.id).select("*").single());
  res.json(row);
 } catch(e){fail(res,e);}
});
app.delete("/api/posts/:id",async(req,res)=>{
 try { await db("posts",supabase.from("posts").delete().eq("id",req.params.id)); res.json({ok:true}); } catch(e){fail(res,e);}
});
app.post("/api/posts/:id/retry",async(req,res)=>{
 try {
  const row=await db("posts",supabase.from("posts").update({status:"scheduled",error:null,scheduled_at:new Date().toISOString(),updated_at:new Date().toISOString()}).eq("id",req.params.id).select("*").single());
  res.json(row);
 } catch(e){fail(res,e);}
});
app.post("/api/control/pause",async(req,res)=>{
 try { await db("settings",supabase.from("settings").upsert({key:"paused",value:req.body.paused?"true":"false"})); res.json({ok:true,paused:!!req.body.paused}); } catch(e){fail(res,e);}
});
app.post("/api/templates",async(req,res)=>{
 try {
  const {name,message,media_url,media_key,media_type}=req.body;
  if(!name) throw Error("Template name is required.");
  const row=await db("templates",supabase.from("templates").insert({name,message:message||"",media_url:media_url||null,media_key:media_key||null,media_type:media_type||"none"}).select("*").single());
  res.json(row);
 } catch(e){fail(res,e);}
});
app.delete("/api/templates/:id",async(req,res)=>{
 try { await db("templates",supabase.from("templates").delete().eq("id",req.params.id)); res.json({ok:true}); } catch(e){fail(res,e);}
});
app.get("/api/backup",async(_,res)=>{
 try {
  const [channels,posts,templates,settings]=await Promise.all([
   db("channels",supabase.from("channels").select("id,name,chat_id,created_at")), 
   db("posts",supabase.from("posts").select("*")),
   db("templates",supabase.from("templates").select("*")),
   db("settings",supabase.from("settings").select("*"))
  ]);
  res.setHeader("Content-Disposition",`attachment; filename="telegram-backup-${new Date().toISOString().slice(0,10)}.json"`);
  res.json({version:1,created_at:new Date().toISOString(),channels,posts,templates,settings});
 } catch(e){fail(res,e);}
});
app.post("/api/backup/restore",async(req,res)=>{
 try {
  const b=req.body;
  if(!b || !Array.isArray(b.posts) || !Array.isArray(b.templates)) throw Error("Invalid backup file.");
  // Restore posts/templates only; bot tokens are deliberately never exported.
  if(b.posts.length) await db("posts",supabase.from("posts").upsert(b.posts.map(({id,...p})=>({...p}))));
  if(b.templates.length) await db("templates",supabase.from("templates").upsert(b.templates.map(({id,...p})=>({...p}))));
  res.json({ok:true});
 } catch(e){fail(res,e);}
});

// Scheduler: one due post at a time, status transitions are persisted in Supabase.
let busy=false;
async function tick(){
 if(busy) return; busy=true;
 try {
  const paused=await db("settings",supabase.from("settings").select("value").eq("key","paused").maybeSingle());
  if(paused?.value==="true") return;
  const due=await db("posts",supabase.from("posts").select("*").eq("status","scheduled").lte("scheduled_at",new Date().toISOString()).order("scheduled_at").limit(10));
  for(const p of due){
   try {
    const ch=await getChannel(p.channel_id);
    let result;
    if(p.media_url){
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
    } else {
     result=await telegram(ch,"sendMessage",{chat_id:ch.chat_id,text:p.message});
    }
    const sentAt=new Date().toISOString();
    if(p.repeat_rule==="daily" || p.repeat_rule==="weekly"){
     const next=new Date(p.scheduled_at);
     do { next.setUTCDate(next.getUTCDate()+(p.repeat_rule==="daily"?1:1)); }
     while(p.repeat_rule==="weekly" && p.repeat_days?.length && !p.repeat_days.includes(String(next.getUTCDay())));
     await supabase.from("posts").update({scheduled_at:next.toISOString(),last_sent_at:sentAt,last_message_id:result.message_id,status:"scheduled",error:null}).eq("id",p.id);
    } else {
     await supabase.from("posts").update({status:"sent",sent_at:sentAt,last_message_id:result.message_id,error:null}).eq("id",p.id);
    }
   } catch(e) {
    await supabase.from("posts").update({status:"failed",error:e.message,updated_at:new Date().toISOString()}).eq("id",p.id);
   }
  }
 } catch(e){ console.error("Scheduler error:",e.message); }
 finally {busy=false;}
}
setInterval(tick,5000);
app.listen(PORT,()=>console.log(`Telegram Management Pro running on ${PORT}`));
