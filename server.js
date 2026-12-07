const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'data.json');
const ADMIN_PASSWORD_FILE = path.join(__dirname, '.admin-password');
const adminSessions = new Map();
const licenseSessions = new Map();
const loginAttempts = new Map();

app.disable('x-powered-by');
app.use((req,res,next)=>{
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','SAMEORIGIN');
  res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
  next();
});
app.use(express.json({limit:'3mb'}));
app.use(express.static(__dirname, { extensions:['html'], dotfiles:'ignore' }));

const ROLE_DEFAULTS={
 owner:{downloadTool:true,generatePin:true,viewSummary:true,viewFullReport:true,viewScanHistory:true,viewDownloads:true,runScan:true},
 staff:{downloadTool:true,generatePin:true,viewSummary:true,viewFullReport:true,viewScanHistory:true,viewDownloads:true,runScan:true},
 buyer:{downloadTool:true,generatePin:true,viewSummary:true,viewFullReport:true,viewScanHistory:true,viewDownloads:true,runScan:true},
 partner:{downloadTool:true,generatePin:true,viewSummary:true,viewFullReport:false,viewScanHistory:true,viewDownloads:true,runScan:true},
 tester:{downloadTool:true,generatePin:true,viewSummary:true,viewFullReport:true,viewScanHistory:true,viewDownloads:false,runScan:true}
};
const PERMISSION_KEYS=Object.keys(ROLE_DEFAULTS.owner);
function getRolePermissions(d,role){
  const stored=d.rolePermissions&&d.rolePermissions[role]||{};
  return {...ROLE_DEFAULTS[role],...stored};
}
function allowed(req,key){
  const d=readData();
  return getRolePermissions(d,req.license.role)[key]===true;
}
function requirePermission(key){
  return (req,res,next)=>allowed(req,key)?next():res.status(403).json({error:'Your license role does not have permission for this feature'});
}
function readData(){
  try { return {...{p:null,r:[],c:{},webhook:'',licenses:[],pins:[],scans:[],downloads:[],toolUrl:'',rolePermissions:{}},...JSON.parse(fs.readFileSync(DATA_FILE,'utf8'))}; }
  catch { return {p:null,r:[],c:{},webhook:'',licenses:[],pins:[],scans:[],downloads:[],toolUrl:''}; }
}
function writeData(d){
  const tmp=DATA_FILE+'.tmp';
  fs.writeFileSync(tmp, JSON.stringify(d,null,2), {mode:0o600});
  fs.renameSync(tmp,DATA_FILE);
}
function password(){
  if(process.env.ADMIN_PASSWORD) return process.env.ADMIN_PASSWORD;
  if(fs.existsSync(ADMIN_PASSWORD_FILE)) return fs.readFileSync(ADMIN_PASSWORD_FILE,'utf8').trim();
  fs.writeFileSync(ADMIN_PASSWORD_FILE,'1234\n',{mode:0o600});
  return '1234';
}
function sha(s){ return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function safeEqual(a,b){
  const x=Buffer.from(String(a)), y=Buffer.from(String(b));
  return x.length===y.length && crypto.timingSafeEqual(x,y);
}
function tokenFrom(req){return (req.headers.authorization||'').replace(/^Bearer\s+/i,'');}
function auth(req,res,next){
  const t=tokenFrom(req), exp=adminSessions.get(t);
  if(!t || !exp || exp<Date.now()){adminSessions.delete(t);return res.status(401).json({error:'Unauthorized'});}
  next();
}
function authLicense(req,res,next){
  const t=tokenFrom(req), s=licenseSessions.get(t);
  if(!t || !s || s.exp<Date.now()){licenseSessions.delete(t);return res.status(401).json({error:'License session expired'});}
  const d=readData(), l=d.licenses.find(x=>x.id===s.licenseId);
  if(!l || l.revoked || (l.expiresAt && l.expiresAt<Date.now())){licenseSessions.delete(t);return res.status(403).json({error:'License inactive'});}
  req.license=l;req.licenseId=l.id;next();
}
function ownerOrStaff(req,res,next){
  if(!['owner','staff'].includes(req.license.role))return res.status(403).json({error:'This action is available to staff licenses only'});
  next();
}
function rateLimit(req,res,next){
  const ip=req.ip||req.socket.remoteAddress||'unknown', now=Date.now(), a=(loginAttempts.get(ip)||[]).filter(t=>now-t<10*60*1000);
  if(a.length>=12)return res.status(429).json({error:'Too many attempts. Try again later.'});
  a.push(now);loginAttempts.set(ip,a);next();
}
function validWebhook(url){
  return !url || /^https:\/\/(discord\.com|discordapp\.com)\/api\/webhooks\/\d+\/[\w.-]+$/i.test(url);
}
async function notifyDiscord(order){
  const d=readData(), url=d.webhook || process.env.DISCORD_WEBHOOK_URL;
  if(!url || !validWebhook(url)) return;
  const embed={title:'🛒 طلب شراء جديد — Dpx Pc Check',color:3447003,fields:[
    {name:'المنتج',value:String(order.pn||'—').slice(0,200)},
    {name:'السعر',value:`${Number(order.price||0).toLocaleString('en-US')} دج`,inline:true},
    {name:'Discord',value:String(order.d||'—').slice(0,100),inline:true},
    {name:'ملاحظة',value:String(order.n||'لا توجد').slice(0,900)},
    {name:'رقم الطلب',value:String(order.id||'—')}
  ],timestamp:new Date().toISOString()};
  try{await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'Dpx Pc Check Orders',embeds:[embed]})});}
  catch(e){console.error('Discord webhook failed:',e.message);}
}
function licensePublic(l){
  return {id:l.id,name:l.name,role:l.role,createdAt:l.createdAt,expiresAt:l.expiresAt,revoked:l.revoked,codeLast4:l.codeLast4};
}
function newPin(d,licenseId){
  let pin;
  do{pin=String(crypto.randomInt(1000,10000));}
  while(d.pins.some(x=>x.pin===pin && x.expiresAt>Date.now()));
  const p={id:crypto.randomUUID(),pin,licenseId,createdAt:Date.now(),expiresAt:Date.now()+10*60*1000,status:'waiting'};
  d.pins.unshift(p);d.pins=d.pins.slice(0,1000);writeData(d);return p;
}

app.post('/api/login',rateLimit,(req,res)=>{
  const pass=String(req.body.password||'');
  if(!safeEqual(sha(pass),sha(password()))) return res.status(401).json({error:'Invalid password'});
  const token=crypto.randomBytes(32).toString('hex');
  adminSessions.set(token,Date.now()+8*60*60*1000);
  res.json({token});
});
app.get('/api/state',(req,res)=>{
  const d=readData(), t=tokenFrom(req), isAdmin=adminSessions.has(t)&&adminSessions.get(t)>Date.now();
  res.json({p:d.p,r:isAdmin?d.r:undefined,c:d.c||{}});
});
app.put('/api/state',auth,(req,res)=>{
  const d=readData(), {p,r,c}=req.body||{};
  if(Array.isArray(p))d.p=p;if(Array.isArray(r))d.r=r;if(c&&typeof c==='object')d.c=c;
  writeData(d);res.json({ok:true});
});
app.post('/api/orders',async(req,res)=>{
  const o=req.body||{};
  if(!o.pn||!o.d)return res.status(400).json({error:'Missing order fields'});
  const d=readData(),order={id:crypto.randomUUID(),pid:String(o.pid||''),pn:String(o.pn).slice(0,120),price:Math.max(0,Number(o.price)||0),d:String(o.d).slice(0,60),n:String(o.n||'').slice(0,300),st:'pending',at:Date.now(),link:''};
  d.r=Array.isArray(d.r)?d.r:[];d.r.unshift(order);writeData(d);await notifyDiscord(order);res.status(201).json({order});
});
app.put('/api/webhook',auth,(req,res)=>{
  const url=String(req.body.url||'').trim();
  if(!validWebhook(url))return res.status(400).json({error:'Invalid Discord webhook URL'});
  const d=readData();d.webhook=url;writeData(d);res.json({ok:true});
});
app.put('/api/password',auth,(req,res)=>{
  const current=String(req.body.current||''), next=String(req.body.next||'');
  if(!safeEqual(sha(current),sha(password())))return res.status(401).json({error:'Wrong current password'});
  if(next.length<8||next.length>128)return res.status(400).json({error:'Password must be 8-128 characters'});
  fs.writeFileSync(ADMIN_PASSWORD_FILE,next+'\n',{mode:0o600});delete process.env.ADMIN_PASSWORD;adminSessions.clear();res.json({ok:true});
});

/* Admin-only license issuance and revocation */
app.get('/api/licenses',auth,(req,res)=>{const d=readData();res.json(d.licenses.map(licensePublic).reverse());});
app.post('/api/licenses',auth,(req,res)=>{
  const name=String(req.body.name||'').trim().slice(0,70),role=String(req.body.role||'buyer'),days=Number(req.body.days);
  if(!name||!['owner','staff','buyer','partner','tester'].includes(role)||!Number.isInteger(days)||days<0||days>3650)
    return res.status(400).json({error:'Invalid license details'});
  const d=readData(),key='DPX-'+crypto.randomBytes(4).toString('hex').toUpperCase()+'-'+crypto.randomBytes(3).toString('hex').toUpperCase();
  const l={id:crypto.randomUUID(),name,role,keyHash:sha(key),codeLast4:key.slice(-4),createdAt:Date.now(),expiresAt:days?Date.now()+days*86400000:null,revoked:false};
  d.licenses.push(l);writeData(d);res.status(201).json({license:licensePublic(l),key});
});
app.delete('/api/licenses/:id',auth,(req,res)=>{
  const d=readData(),l=d.licenses.find(x=>x.id===req.params.id);
  if(!l)return res.status(404).json({error:'License not found'});
  l.revoked=true;licenseSessions.forEach((v,k)=>{if(v.licenseId===l.id)licenseSessions.delete(k)});writeData(d);res.json({ok:true});
});
app.get('/api/role-permissions',auth,(req,res)=>{
  const d=readData(),out={};
  for(const role of Object.keys(ROLE_DEFAULTS))out[role]=getRolePermissions(d,role);
  res.json(out);
});
app.put('/api/role-permissions',auth,(req,res)=>{
  const role=String(req.body.role||''),incoming=req.body.permissions||{};
  if(!ROLE_DEFAULTS[role]||!incoming||typeof incoming!=='object')return res.status(400).json({error:'Invalid role or permissions'});
  const clean={};
  for(const key of PERMISSION_KEYS)clean[key]=incoming[key]===true;
  const d=readData();d.rolePermissions=d.rolePermissions||{};d.rolePermissions[role]=clean;writeData(d);
  res.json({ok:true,permissions:clean});
});
app.post('/api/role-permissions/reset',auth,(req,res)=>{
  const role=String(req.body.role||'');
  if(!ROLE_DEFAULTS[role])return res.status(400).json({error:'Invalid role'});
  const d=readData();d.rolePermissions=d.rolePermissions||{};delete d.rolePermissions[role];writeData(d);
  res.json({ok:true,permissions:ROLE_DEFAULTS[role]});
});

app.get('/api/tool-url',auth,(req,res)=>{const d=readData();res.json({url:d.toolUrl||''});});
app.put('/api/tool-url',auth,(req,res)=>{
  const url=String(req.body.url||'').trim();
  if(url && !/^https:\/\/[^\s]+$/i.test(url))return res.status(400).json({error:'Invalid download URL'});
  const d=readData();d.toolUrl=url;writeData(d);res.json({ok:true});
});

/* License holder login and dashboard */
app.post('/api/license/login',rateLimit,(req,res)=>{
  const key=String(req.body.key||'').trim().toUpperCase();
  if(!/^DPX-[A-F0-9]{8}-[A-F0-9]{6}$/.test(key))return res.status(401).json({error:'Invalid license'});
  const d=readData(),hash=sha(key),l=d.licenses.find(x=>safeEqual(x.keyHash,hash));
  if(!l||l.revoked||(l.expiresAt&&l.expiresAt<Date.now()))return res.status(401).json({error:'License inactive'});
  const token=crypto.randomBytes(32).toString('hex');
  licenseSessions.set(token,{licenseId:l.id,exp:Date.now()+12*60*60*1000});
  res.json({token,license:licensePublic(l)});
});
app.get('/api/license/dashboard',authLicense,(req,res)=>{
  const d=readData(),id=req.licenseId;
  res.json({
    license:licensePublic(req.license),
    permissions:getRolePermissions(d,req.license.role),
    pins:allowed(req,'generatePin')?d.pins.filter(x=>x.licenseId===id).slice(0,30):[],
    scans:allowed(req,'viewScanHistory')?d.scans.filter(x=>x.licenseId===id).sort((a,b)=>b.createdAt-a.createdAt).slice(0,100).map(x=>allowed(req,'viewFullReport')?x:{...x,full:{}}):[],
    downloads:allowed(req,'viewDownloads')?d.downloads.filter(x=>x.licenseId===id).sort((a,b)=>b.at-a.at).slice(0,100):[],
    toolUrl:allowed(req,'downloadTool')?(d.toolUrl||''):''
  });
});
app.post('/api/license/pin',authLicense,requirePermission('generatePin'),(req,res)=>{
  const d=readData(),active=d.pins.filter(x=>x.licenseId===req.licenseId&&x.expiresAt>Date.now());
  if(active.length>=5)return res.status(429).json({error:'You already have 5 active PINs'});
  const p=newPin(d,req.licenseId);res.status(201).json({pin:p.pin,expiresAt:p.expiresAt,id:p.id});
});
app.post('/api/license/download',authLicense,requirePermission('downloadTool'),(req,res)=>{
  const d=readData();if(!d.toolUrl)return res.status(409).json({error:'Tool download is not configured yet'});
  const rec={id:crypto.randomUUID(),licenseId:req.licenseId,name:'Dpx Pc Check Tool',at:Date.now()};
  d.downloads.unshift(rec);d.downloads=d.downloads.slice(0,5000);writeData(d);
  res.json({url:d.toolUrl,download:rec});
});

/* Integration endpoints for the desktop inspection application */
app.post('/api/license/scan-progress',authLicense,requirePermission('runScan'),(req,res)=>{
  const d=readData(),scanId=String(req.body.scanId||'').slice(0,80);
  if(!scanId)return res.status(400).json({error:'scanId is required'});
  let s=d.scans.find(x=>x.id===scanId&&x.licenseId===req.licenseId);
  if(!s){s={id:scanId,licenseId:req.licenseId,createdAt:Date.now(),progress:0,status:'running',summary:{},full:{}};d.scans.unshift(s);}
  s.progress=Math.max(0,Math.min(100,Math.round(Number(req.body.progress)||0)));
  s.status=String(req.body.status||'running').slice(0,40);
  s.message=String(req.body.message||'').slice(0,300);
  s.player=String(req.body.player||s.player||'').slice(0,80);
  if(s.progress>=100)s.completedAt=Date.now();
  writeData(d);res.json({ok:true,progress:s.progress});
});
app.post('/api/license/scans',authLicense,requirePermission('runScan'),(req,res)=>{
  const d=readData(),o=req.body||{},id=String(o.scanId||crypto.randomUUID()).slice(0,80);
  const full=o.full&&typeof o.full==='object'?o.full:{};
  const summary=o.summary&&typeof o.summary==='object'?o.summary:{};
  if(Buffer.byteLength(JSON.stringify(full))+Buffer.byteLength(JSON.stringify(summary))>700000)
    return res.status(413).json({error:'Scan report is too large'});
  let s=d.scans.find(x=>x.id===id&&x.licenseId===req.licenseId);
  if(!s){s={id,licenseId:req.licenseId,createdAt:Date.now()};d.scans.unshift(s);}
  s.player=String(o.player||'').slice(0,80);
  s.pin=String(o.pin||'').slice(0,4);
  s.result=String(o.result||'Completed').slice(0,80);
  s.summary=summary;s.full=full;
  s.summaryText=String(o.summaryText||'').slice(0,2000);
  s.status='completed';s.progress=100;s.completedAt=Date.now();
  d.scans=d.scans.slice(0,1000);writeData(d);res.status(201).json({ok:true,scanId:id});
});
app.get('/health',(req,res)=>res.json({ok:true}));
app.listen(PORT,()=>console.log(`Dpx Pc Check server running on port ${PORT}`));
