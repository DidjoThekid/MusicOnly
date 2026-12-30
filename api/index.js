import express from 'express'; import cookie from 'cookie-parser'; import bcrypt from 'bcryptjs';
import crypto from 'crypto'; import pg from 'pg'; import QR from 'qrcode'; import {authenticator} from 'otplib';
import {Resend} from 'resend'; import {handleUpload} from '@vercel/blob/client'; import {del} from '@vercel/blob';
const E=process.env, DB=(E.DATABASE_URL||E.POSTGRES_URL||'').trim(), db=new pg.Pool({connectionString:DB}), mailer=new Resend(E.RESEND_API_KEY||'cle_absente');
const q=async(s,p)=>(await db.query(s,p)).rows;
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const sign=id=>crypto.createHmac('sha256',E.SECRET).update('unsub'+id).digest('hex');
const esc=s=>String(s).replace(/[&<>"']/g,c=>`&#${c.charCodeAt(0)};`);
const fail=(m,s=400)=>{throw Object.assign(new Error(m),{status:s})};
async function mail(to,subject,html){const {error}=await mailer.emails.send({from:E.MAIL_FROM,to,subject,html});if(error){console.error(error);fail("Le mail n'a pas pu être envoyé",502)}}
async function sendCode(u){const c=String(crypto.randomInt(100000,1000000));
 await q("update users set code=$1,code_exp=now()+interval '15 min',tries=0 where id=$2",[sha(c),u.id]);
 await mail(u.email,'Ton code MusicOnly',`<p>Ton code : <b style="font-size:24px">${c}</b> (valable 15 minutes)</p>`)}
// 5 erreurs = compte bloqué 15 minutes
async function wrong(u,msg){await q("update users set tries=case when tries>=4 then 0 else tries+1 end, locked_until=case when tries>=4 then now()+interval '15 min' else locked_until end where id=$1",[u.id]);fail(msg)}
async function find(email){const [u]=await q('select * from users where email=$1',[String(email||'').toLowerCase().trim()]);
 if(u?.locked_until>new Date())fail('Trop d’essais. Réessaie dans 15 minutes.',429);return u}
async function login(res,u){const t=crypto.randomBytes(32).toString('hex');
 await q("insert into sessions values($1,$2,now()+interval '14 days')",[sha(t),u.id]);
 await q('update users set tries=0 where id=$1',[u.id]);
 res.cookie('s',t,{httpOnly:true,secure:true,sameSite:'lax',maxAge:12096e5})}
const goodPass=p=>{if(typeof p!=='string'||p.length<10||p.length>72)fail('Mot de passe : entre 10 et 72 caractères')};

const app=express(); app.use(express.json({limit:'100kb'}),cookie());
app.use((req,res,next)=>{if(!/^postgres(ql)?:\/\//.test(DB))fail('DATABASE_URL est absente ou mal écrite : elle doit commencer par postgresql://',503);next()});
app.use(async(req,res,next)=>{if(req.cookies.s){const [u]=await q('select u.* from sessions s join users u on u.id=s.user_id where s.token=$1 and s.expires>now() and u.banned is null',[sha(req.cookies.s)]);req.user=u}next()});
const auth=(req,res,next)=>{if(!req.user)fail('Connecte-toi d’abord',401);next()};
const admin=(req,res,next)=>{if(!req.user?.admin)fail('Accès refusé',403);if(!req.user.totp)fail('Active d’abord Google Authenticator dans Mon compte',403);next()};

app.post('/api/register',async(req,res)=>{const {pseudo,password,newsletter}=req.body,email=String(req.body.email||'').toLowerCase().trim();
 if(!/^[\w.-]{3,20}$/.test(pseudo))fail('Pseudo : 3 à 20 lettres, chiffres, . _ -');
 if(!/^\S+@\S+\.\S+$/.test(email))fail('Adresse mail invalide');goodPass(password);if(!req.body.ok)fail('Tu dois accepter les conditions');
 const [u]=await q('insert into users(pseudo,email,pass,newsletter) values($1,$2,$3,$4) on conflict do nothing returning *',[pseudo,email,await bcrypt.hash(password,12),!!newsletter]);
 if(!u)fail('Pseudo ou mail déjà utilisé');await sendCode(u);res.json({ok:1})});
// renvoi de code / mot de passe oublié
app.post('/api/code',async(req,res)=>{const u=await find(req.body.email);
 if(u&&!(u.code_exp-Date.now()>14*60e3))await sendCode(u);res.json({ok:1})});
// valide le mail ; change le mot de passe si "password" est fourni
app.post('/api/verify',async(req,res)=>{const u=await find(req.body.email),{code,password}=req.body;
 if(!u)fail('Code invalide');if(!u.code||u.code_exp<new Date()||sha(String(code))!==u.code)await wrong(u,'Code invalide ou expiré');
 if(password){goodPass(password);await q('update users set pass=$1 where id=$2',[await bcrypt.hash(password,12),u.id]);await q('delete from sessions where user_id=$1',[u.id])}
 await q('update users set verified=true,code=null,locked_until=null,admin=$1 where id=$2',[u.email===E.ADMIN_EMAIL?.toLowerCase(),u.id]);res.json({ok:1})});
app.post('/api/login',async(req,res)=>{const u=await find(req.body.email),{password,otp}=req.body;
 if(!u)fail('Mail ou mot de passe incorrect');
 if(!await bcrypt.compare(String(password),u.pass))await wrong(u,'Mail ou mot de passe incorrect');
 if(u.banned)fail('Compte banni : '+u.banned,403);
 if(!u.verified)fail('Mail non vérifié : demande un code',403);
 if(u.totp){if(!otp)return res.json({need2fa:1});if(!authenticator.check(String(otp),u.totp))await wrong(u,'Code Authenticator incorrect')}
 await login(res,u);res.json({ok:1})});
app.post('/api/logout',async(req,res)=>{await q('delete from sessions where token=$1',[sha(req.cookies.s||'')]);res.clearCookie('s').json({ok:1})});
app.get('/api/me',async(req,res)=>{const u=req.user;res.json(u?{pseudo:u.pseudo,admin:u.admin,twofa:!!u.totp,newsletter:u.newsletter,warnings:await q('select reason,created from warnings where user_id=$1',[u.id])}:null)});
app.post('/api/2fa/setup',auth,async(req,res)=>{if(req.user.totp)fail('Déjà activé');const s=authenticator.generateSecret();
 await q('update users set totp_pending=$1 where id=$2',[s,req.user.id]);
 res.json({secret:s,qr:await QR.toDataURL(authenticator.keyuri(req.user.email,'MusicOnly',s))})});
app.post('/api/2fa/enable',auth,async(req,res)=>{const u=req.user;if(!u.totp_pending||!authenticator.check(String(req.body.otp),u.totp_pending))fail('Code incorrect');
 await q('update users set totp=totp_pending,totp_pending=null where id=$1',[u.id]);res.json({ok:1})});
app.post('/api/newsletter',auth,async(req,res)=>{await q('update users set newsletter=$1 where id=$2',[!!req.body.on,req.user.id]);res.json({ok:1})});
app.get('/api/unsubscribe',async(req,res)=>{const {id,t}=req.query;if(t!==sign(id))fail('Lien invalide');await q('update users set newsletter=false where id=$1',[id]);res.send('Désinscription faite.')});

app.post('/api/upload',async(req,res)=>{res.json(await handleUpload({body:req.body,request:req,
 onBeforeGenerateToken:async()=>{if(!req.user)fail('Connexion requise',401);return {allowedContentTypes:['audio/mpeg','audio/mp4','audio/x-m4a','audio/wav','audio/ogg'],maximumSizeInBytes:20e6,addRandomSuffix:true}},
 onUploadCompleted:async()=>{}}))});
app.get('/api/tracks',async(req,res)=>res.json(await q(`select t.id,t.title,t.url,u.pseudo,count(l.user_id)::int likes,coalesce(bool_or(l.user_id=$1),false) liked
 from tracks t join users u on u.id=t.user_id left join likes l on l.track_id=t.id where u.banned is null and (t.title ilike $2 or u.pseudo ilike $2)
 group by t.id,u.pseudo order by t.created desc limit 100`,[req.user?.id||0,`%${req.query.s||''}%`])));
app.post('/api/tracks',auth,async(req,res)=>{const {title,url}=req.body;
 if(!title?.trim()||title.length>80||!/^https:\/\/[\w-]+\.public\.blob\.vercel-storage\.com\//.test(url))fail('Titre ou fichier invalide');
 await q('insert into tracks(user_id,title,url) values($1,$2,$3)',[req.user.id,title.trim(),url]);res.json({ok:1})});
app.post('/api/tracks/:id/like',auth,async(req,res)=>{const p=[req.user.id,req.params.id];
 const r=await q('delete from likes where user_id=$1 and track_id=$2 returning 1',p);if(!r.length)await q('insert into likes values($1,$2)',p);res.json({ok:1})});
app.post('/api/tracks/:id/report',auth,async(req,res)=>{await q('insert into reports values($1,$2,$3) on conflict do nothing',[req.user.id,req.params.id,String(req.body.reason||'').slice(0,300)]);res.json({ok:1})});

app.get('/api/admin',admin,async(req,res)=>res.json({
 users:await q('select id,pseudo,email,banned,admin,(select count(*)::int from warnings w where w.user_id=u.id) warns from users u order by id desc'),
 reports:await q('select r.reason,t.id,t.title,t.url,t.user_id,u.pseudo from reports r join tracks t on t.id=r.track_id join users u on u.id=t.user_id')}));
app.post('/api/admin/sanction',admin,async(req,res)=>{const {id,type}=req.body,reason=String(req.body.reason||'').trim();
 const [u]=await q('select * from users where id=$1 and not admin',[id]);if(!u)fail('Compte introuvable ou administrateur');
 if(type==='unban'){await q('update users set banned=null where id=$1',[id]);await q('delete from warnings where user_id=$1',[id]);return res.json({ok:1})}
 if(!reason)fail('La raison est obligatoire');let ban=type==='ban',n=0;
 if(type==='warn'){if(u.banned)fail('Compte déjà banni');await q('insert into warnings(user_id,reason) values($1,$2)',[id,reason]);
  [{n}]=await q('select count(*)::int n from warnings where user_id=$1',[id]);ban=n>=3}
 if(ban){await q('update users set banned=$1 where id=$2',[reason,id]);await q('delete from sessions where user_id=$1',[id])}
 await mail(u.email,ban?'Ton compte MusicOnly est banni':`Avertissement ${n}/3 sur MusicOnly`,`<p>Bonjour ${esc(u.pseudo)},</p><p>${ban?'Ton compte a été banni.':`Tu as reçu l’avertissement ${n} sur 3. Au troisième, le compte est banni.`}</p><p><b>Raison :</b> ${esc(reason)}</p>`);
 res.json({ok:1})});
app.post('/api/admin/delete-track',admin,async(req,res)=>{const [t]=await q('delete from tracks where id=$1 returning url',[req.body.id]);if(t)await del(t.url);res.json({ok:1})});
app.post('/api/admin/newsletter',admin,async(req,res)=>{const {subject,text}=req.body;if(!subject?.trim()||!text?.trim())fail('Sujet et message obligatoires');
 const list=await q('select id,email from users where newsletter and verified and banned is null');
 for(let i=0;i<list.length;i+=100){const {error}=await mailer.batch.send(list.slice(i,i+100).map(u=>({from:E.MAIL_FROM,to:u.email,subject,
  html:`<div style="white-space:pre-wrap">${esc(text)}</div><p><a href="${E.APP_URL}/api/unsubscribe?id=${u.id}&t=${sign(u.id)}">Se désinscrire</a></p>`})));if(error)fail('Envoi interrompu : '+error.message,502)}
 res.json({sent:list.length})});
app.use((e,req,res,next)=>{if(!e.status)console.error(e);
 const hint=e.code==='42P01'?'Les tables n’existent pas : exécute schema.sql dans Neon':['ENOTFOUND','ECONNREFUSED','ETIMEDOUT','28P01','28000','3D000'].includes(e.code)?'Base de données injoignable : vérifie DATABASE_URL':'Erreur du serveur';
 res.status(e.status||500).json({error:e.status?e.message:hint})});
export default app;
