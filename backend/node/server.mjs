import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { Pool } from 'pg';
import { random, hash, equal, challenge, seal, unseal, sign, verify, itemId, webhookItem } from './core.mjs';
import { ApiError, exchange, get, readListing, validateTokens } from './mercado.mjs';

const env=process.env;
const origin=new URL(env.PUBLIC_URL||'http://localhost:3000');
if(origin.pathname!=='/'||origin.search||origin.hash||origin.username||origin.password||!(origin.protocol==='https:'||(origin.protocol==='http:'&&['localhost','127.0.0.1'].includes(origin.hostname)))) throw new Error('PUBLIC_URL debe ser un origen HTTPS (HTTP solo local)');
if(env.NODE_ENV==='production'&&origin.protocol!=='https:') throw new Error('PUBLIC_URL debe usar HTTPS en producción');
for(const k of ['DATABASE_URL','ML_CLIENT_SECRET','TOKEN_ENCRYPTION_KEY','SESSION_SECRET','ADMIN_PASSWORD','WEBHOOK_SECRET']){
  if(!env[k]||(['TOKEN_ENCRYPTION_KEY','SESSION_SECRET','WEBHOOK_SECRET'].includes(k)&&env[k].length<32)||(k==='ADMIN_PASSWORD'&&env[k].length<16)) throw new Error('Configuración requerida o insuficiente: '+k);
}
const config={appId:env.ML_APP_ID||'3391562909400443',clientSecret:env.ML_CLIENT_SECRET,redirect:origin.origin+'/oauth/callback'};
const pool=new Pool({connectionString:env.DATABASE_URL,max:8,connectionTimeoutMillis:3000,statement_timeout:5000});
pool.on('error',()=>console.error('Conexión PostgreSQL interrumpida'));
await pool.query(await readFile(new URL('./schema.sql',import.meta.url),'utf8'));
const key=env.TOKEN_ENCRYPTION_KEY, sessionKey=env.SESSION_SECRET;
const cookieName=origin.protocol==='https:'?'__Host-monitor':'monitor';
const secure=origin.protocol==='https:'?'; Secure':'';
const interval=30*60;
const MAX_ITEMS=100;
const sql= (q,p=[])=>pool.query(q,p);
const publicDir=new URL('./public/',import.meta.url);
async function tx(fn){
  const c=await pool.connect();
  try{await c.query('BEGIN');const value=await fn(c);await c.query('COMMIT');return value;}
  catch(e){await c.query('ROLLBACK').catch(()=>{});throw e;}finally{c.release();}
}
async function saveTokens(c,t,nickname){
  await c.query(`INSERT INTO oauth_account(singleton,user_id,nickname,encrypted_tokens,expires_at,needs_auth)
    VALUES(true,$1,$2,$3,$4,false) ON CONFLICT(singleton) DO UPDATE SET user_id=excluded.user_id,nickname=excluded.nickname,
    encrypted_tokens=excluded.encrypted_tokens,expires_at=excluded.expires_at,needs_auth=false`,
    [t.user_id,nickname,seal(t,key),new Date(t.expires_at)]);
}
async function accessToken(forceIf){
  // A one-time refresh token must never be used by two workers concurrently.
  const result=await tx(async c=>{
    await c.query('SELECT pg_advisory_xact_lock(33915629)');
    const a=(await c.query('SELECT * FROM oauth_account WHERE singleton=true')).rows[0];
    if(!a||a.needs_auth) return {error:true};
    const t=unseal(a.encrypted_tokens,key);
    if(t.expires_at>Date.now()+120000&&(!forceIf||forceIf!==t.access_token)) return {token:t.access_token};
    try{
      const n=validateTokens(await exchange(config,{grant_type:'refresh_token',refresh_token:t.refresh_token}));
      if(n.user_id!==a.user_id) return {error:true};
      await saveTokens(c,n,a.nickname);
      return {token:n.access_token};
    }catch(e){
      if(e instanceof ApiError&&[400,401,403].includes(e.status)){await c.query('UPDATE oauth_account SET needs_auth=true WHERE singleton=true');return {error:true};}
      throw e;
    }
  });
  if(result.error)throw new ApiError(401,'Conecta nuevamente Mercado Libre');
  return result.token;
}
async function listing(id){
  const token=await accessToken();
  try{return await readListing(id,token);}
  catch(e){if(e.status!==401)throw e;return readListing(id,await accessToken(token));}
}
function respond(res,status,value,type='application/json; charset=utf-8'){
  res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://auth.mercadolibre.com.co",...(secure?{'Strict-Transport-Security':'max-age=31536000'}:{})});
  res.end(type.startsWith('application/json')?JSON.stringify(value):value);
}
function redirect(res,where,cookie){
  res.writeHead(303,{Location:where,'Cache-Control':'no-store','Referrer-Policy':'no-referrer',...(cookie?{'Set-Cookie':cookie}:{})});res.end();
}
function session(req){
  const value=(req.headers.cookie||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(cookieName+'='))?.slice(cookieName.length+1)||'';
  return verify(value,sessionKey);
}
function setCookie(value,maxAge){return cookieName+'='+value+'; Path=/; HttpOnly; SameSite=Lax; Max-Age='+maxAge+secure;}
async function body(req){
  const chunks=[];let size=0;
  for await(const b of req){size+=b.length;if(size>16384)throw new ApiError(413,'Solicitud demasiado grande');chunks.push(b);}
  const raw=Buffer.concat(chunks).toString('utf8');
  if(req.headers['content-type']?.startsWith('application/json')){try{return JSON.parse(raw);}catch{throw new ApiError(400,'JSON inválido');}}
  if(req.headers['content-type']?.startsWith('application/x-www-form-urlencoded'))return Object.fromEntries(new URLSearchParams(raw));
  throw new ApiError(415,'Formato no admitido');
}
const sameOrigin=req=>req.headers.origin===origin.origin;
let attempts=0, loginWindow=0, webhookCount=0, webhookWindow=0, lookupCount=0, lookupWindow=0;
function rate(kind,max){
  const now=Date.now();
  if(kind==='login'){if(now-loginWindow>60000){loginWindow=now;attempts=0;}return ++attempts<=max;}
  if(kind==='lookup'){if(now-lookupWindow>60000){lookupWindow=now;lookupCount=0;}return ++lookupCount<=max;}
  if(now-webhookWindow>60000){webhookWindow=now;webhookCount=0;}return ++webhookCount<=max;
}
const server=http.createServer(async(req,res)=>{
  try{
    const url=new URL(req.url,origin),p=url.pathname,m=req.method;
    if(m==='GET'&&p==='/health'){await sql('SELECT 1');return respond(res,200,{ok:true});}
    if(m==='GET'&&['/','/app.js','/style.css'].includes(p)){
      const file=p==='/'?'index.html':p.slice(1);
      return respond(res,200,await readFile(new URL(file,publicDir)),p==='/'?'text/html; charset=utf-8':p.endsWith('.js')?'text/javascript; charset=utf-8':'text/css; charset=utf-8');
    }
    // The secret URL is optional to configure in DevCenter; notification contents are never trusted as prices.
    if(m==='POST'&&p.startsWith('/webhooks/mercadolibre/')){
      if(!equal(p.slice('/webhooks/mercadolibre/'.length),encodeURIComponent(env.WEBHOOK_SECRET)))return respond(res,404,{error:'Ruta inexistente'});
      if(!rate('webhook',120))return respond(res,429,{error:'Demasiadas notificaciones'});
      const b=await body(req);
      const a=(await sql('SELECT user_id FROM oauth_account WHERE singleton=true AND needs_auth=false')).rows[0];
      const id=a&&webhookItem(b,config.appId,a.user_id);
      if(id)await sql(`UPDATE tracked SET next_check=LEAST(next_check,now()) WHERE item_id=$1 AND (last_attempt IS NULL OR last_attempt<now()-interval '5 minutes')`,[id]);
      return respond(res,200,{ok:true});
    }
    if(m==='POST'&&p==='/login'){
      if(!sameOrigin(req))return respond(res,403,{error:'Origen no válido'});
      if(!rate('login',8))return respond(res,429,{error:'Espera un minuto'});
      const b=await body(req);
      if(typeof b?.password!=='string'||!equal(b.password,env.ADMIN_PASSWORD))return redirect(res,'/?login=error');
      return redirect(res,'/',setCookie(sign({sid:random(),exp:Date.now()+8*3600000},sessionKey),28800));
    }
    const s=session(req);
    if(!s)return respond(res,401,{error:'Inicia sesión en el panel'});
    if(m!=='GET'&&!sameOrigin(req))return respond(res,403,{error:'Origen no válido'});
    if(m==='POST'&&p==='/logout')return redirect(res,'/',setCookie('',0));
    if(m==='POST'&&p==='/oauth/start'){
      const state=random(),verifier=random();
      await tx(async c=>{
        await c.query('DELETE FROM oauth_pending WHERE expires_at<now() OR session_id=$1',[s.sid]);
        await c.query("INSERT INTO oauth_pending VALUES($1,$2,$3,now()+interval '10 minutes')",[hash(state).toString('hex'),s.sid,seal(verifier,key)]);
      });
      const auth=new URL('https://auth.mercadolibre.com.co/authorization');
      auth.search=new URLSearchParams({response_type:'code',client_id:config.appId,redirect_uri:config.redirect,state,code_challenge:challenge(verifier),code_challenge_method:'S256'}).toString();
      return redirect(res,auth.toString());
    }
    if(m==='GET'&&p==='/oauth/callback'){
      const state=url.searchParams.get('state'),code=url.searchParams.get('code');
      if(!state||state.length>200)return redirect(res,'/?oauth=error');
      const pending=(await sql('DELETE FROM oauth_pending WHERE state_hash=$1 AND session_id=$2 AND expires_at>now() RETURNING verifier_encrypted',[hash(state).toString('hex'),s.sid])).rows[0];
      if(!pending||!code||url.searchParams.has('error'))return redirect(res,'/?oauth=error');
      try{
        await tx(async c=>{
          await c.query('SELECT pg_advisory_xact_lock(33915629)');
          const t=validateTokens(await exchange(config,{grant_type:'authorization_code',code,redirect_uri:config.redirect,code_verifier:unseal(pending.verifier_encrypted,key)}));
          const user=await get('/users/me',t.access_token);
          if(String(user.id)!==t.user_id||user.site_id!=='MCO')throw new Error('Cuenta no colombiana');
          const old=(await c.query('SELECT user_id FROM oauth_account WHERE singleton=true')).rows[0];
          if(old&&old.user_id!==t.user_id)throw new Error('Cuenta diferente a la registrada');
          await saveTokens(c,t,String(user.nickname||user.id));
        });
        return redirect(res,'/?oauth=ok');
      }catch{return redirect(res,'/?oauth=error');}
    }
    if(m==='GET'&&p==='/api/status'){
      const a=(await sql('SELECT user_id,nickname,expires_at,needs_auth FROM oauth_account WHERE singleton=true')).rows[0];
      const pause=(await sql('SELECT pause_until FROM monitor_state WHERE singleton=true')).rows[0];
      return respond(res,200,{authenticated:true,connected:!!a&&!a.needs_auth,account:a||null,site:'MCO',interval_minutes:30,max_items:MAX_ITEMS,paused_until:pause.pause_until,redirect_uri:config.redirect});
    }
    if(m==='GET'&&p==='/api/lookup'){
      if(!rate('lookup',10))throw new ApiError(429,'Demasiadas consultas manuales; espera un minuto');
      const id=itemId(url.searchParams.get('id'));if(!id)throw new ApiError(400,'Ingresa ID MCO de publicación o enlace individual');
      const paused=(await sql('SELECT pause_until>now() AS paused FROM monitor_state WHERE singleton=true')).rows[0].paused;
      if(paused)throw new ApiError(429,'Monitor en pausa por límite de la API');
      try{return respond(res,200,await listing(id));}
      catch(e){
        if(e.status===429)await sql("UPDATE monitor_state SET pause_until=GREATEST(pause_until,now()+($1*interval '1 second')) WHERE singleton=true",[Math.max(60,Math.min(86400,e.retry||300))]);
        throw e;
      }
    }
    if(m==='GET'&&p==='/api/tracked')return respond(res,200,(await sql('SELECT * FROM tracked ORDER BY created_at DESC')).rows);
    if(m==='POST'&&p==='/api/tracked'){
      const b=await body(req),id=itemId(b?.item_id);
      if(!id)throw new ApiError(400,'Ingresa un ID MCO de publicación o enlace individual');
      const account=(await sql('SELECT needs_auth FROM oauth_account WHERE singleton=true')).rows[0];
      if(!account||account.needs_auth)throw new ApiError(401,'Conecta Mercado Libre primero');
      await tx(async c=>{
        await c.query('SELECT pg_advisory_xact_lock(33915630)');
        const {rows:[r]}=await c.query('SELECT count(*)::int AS n FROM tracked');
        if(r.n>=MAX_ITEMS)throw new ApiError(409,'Límite inicial de 100 publicaciones');
        await c.query('INSERT INTO tracked(item_id) VALUES($1) ON CONFLICT DO NOTHING',[id]);
      });
      return respond(res,202,{queued:true,item_id:id});
    }
    const match=p.match(/^\/api\/tracked\/(MCO\d{5,20})(?:\/(history|refresh))?$/);
    if(match){
      const [,id,action]=match;
      if(m==='GET'&&action==='history')return respond(res,200,(await sql('SELECT price,regular_price,observed_at,item_status FROM price_history WHERE item_id=$1 ORDER BY observed_at DESC LIMIT 500',[id])).rows.reverse());
      if(m==='DELETE'&&!action){const d=await sql('DELETE FROM tracked WHERE item_id=$1',[id]);return respond(res,d.rowCount?200:404,{removed:!!d.rowCount});}
      if(m==='POST'&&action==='refresh'){
        const d=await sql("UPDATE tracked SET next_check=LEAST(next_check,now()) WHERE item_id=$1 AND (last_attempt IS NULL OR last_attempt<now()-interval '5 minutes')",[id]);
        return respond(res,d.rowCount?202:409,{queued:!!d.rowCount,...(!d.rowCount?{error:'Publicación inexistente o consultada hace menos de 5 minutos'}:{})});
      }
    }
    return respond(res,404,{error:'Ruta inexistente'});
  }catch(e){
    const status=e instanceof ApiError?e.status:500;
    if(status>=500)console.error('Fallo de solicitud:',status);
    if(!res.headersSent)respond(res,status,e instanceof ApiError?{error:e.message}:{error:'Error interno; revisa el estado del servicio'});
  }
});
server.requestTimeout=30000;server.headersTimeout=15000;
let busy=false, stopping=false;
async function poll(){
  if(busy||stopping)return;busy=true;
  let c,lock=false;
  try{
    c=await pool.connect();
    lock=(await c.query('SELECT pg_try_advisory_lock(33915631) AS ok')).rows[0].ok;
    if(!lock)return;
    const a=(await c.query('SELECT needs_auth FROM oauth_account WHERE singleton=true')).rows[0];
    if(!a||a.needs_auth)return;
    const pause=(await c.query('SELECT pause_until>now() AS paused FROM monitor_state WHERE singleton=true')).rows[0];
    if(pause.paused)return;
    const due=(await c.query('SELECT item_id FROM tracked WHERE next_check<=now() ORDER BY next_check LIMIT 20')).rows;
    for(const {item_id:id} of due){
      if(stopping)break;
      // Claim before I/O; crashes retry on the next interval rather than flooding the API.
      const claimed=await c.query("UPDATE tracked SET last_attempt=now(),next_check=now()+($2*interval '1 second') WHERE item_id=$1 AND next_check<=now() RETURNING item_id",[id,interval]);
      if(!claimed.rowCount)continue;
      try{
        const d=await listing(id);
        await tx(async t=>{
          const u=await t.query(`UPDATE tracked SET title=$2,seller_id=$3,category_id=$4,item_status=$5,
            previous_price=price,price=$6,regular_price=$7,checked_at=now(),last_error=NULL WHERE item_id=$1 RETURNING item_id`,
            [id,d.title,d.seller,d.category,d.status,d.price,d.regular]);
          if(u.rowCount)await t.query('INSERT INTO price_history(item_id,price,regular_price,item_status) VALUES($1,$2,$3,$4)',[id,d.price,d.regular,d.status]);
        });
      }catch(e){
        const error=e instanceof ApiError?e.message:'No se obtuvo un precio válido';
        await c.query('UPDATE tracked SET last_error=$2 WHERE item_id=$1',[id,error]);
        if(e.status===429){
          const seconds=Math.max(60,Math.min(86400,e.retry||300));
          await c.query("UPDATE monitor_state SET pause_until=now()+($1*interval '1 second') WHERE singleton=true",[seconds]);
          await c.query("UPDATE tracked SET next_check=GREATEST(now()+($2*interval '1 second'),now()+interval '1 minute') WHERE item_id=$1",[id,seconds]);break;
        }
        if(e.status===401||e.status>=500)break;
      }
    }
  }catch{console.error('Ciclo de monitoreo interrumpido; se reintentará');}
  finally{if(c){if(lock)await c.query('SELECT pg_advisory_unlock(33915631)').catch(()=>{});c.release();}busy=false;}
}
const timer=setInterval(()=>void poll(),15000);
server.listen(Number(env.PORT||3000),'0.0.0.0',()=>{console.log('MonitorPrecios MCO iniciado');void poll();});
for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>{stopping=true;clearInterval(timer);server.close(async()=>{while(busy)await new Promise(r=>setTimeout(r,100));await pool.end();process.exit(0);});setTimeout(()=>process.exit(1),30000).unref();});
