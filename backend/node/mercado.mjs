import { normalizePrice } from './core.mjs';
const API='https://api.mercadolibre.com';
export class ApiError extends Error {
  constructor(status,message,retry=0){super(message);this.status=status;this.retry=retry;}
}
async function request(path,options,fetcher){
  let r;
  try {r=await fetcher(API+path,{...options,redirect:'error',signal:AbortSignal.timeout(10000)});}
  catch {throw new ApiError(503,'Mercado Libre no respondió');}
  if(!r.ok){
    const hdr=r.headers.get('retry-after');
    const retry=hdr?Math.max(0,Number(hdr)||((Date.parse(hdr)-Date.now())/1000)||0):0;
    const msg={400:'Solicitud rechazada por Mercado Libre',401:'Autorización vencida o revocada',403:'Sin permiso para consultar este recurso',404:'Publicación o recurso no disponible',429:'Límite de solicitudes alcanzado'};
    throw new ApiError(r.status,msg[r.status]||'API de Mercado Libre no disponible',retry);
  }
  try{return await r.json();}catch{throw new ApiError(502,'Respuesta no válida de Mercado Libre');}
}
export function exchange(config,fields,fetcher=fetch){
  return request('/oauth/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json'},body:new URLSearchParams({...fields,client_id:config.appId,client_secret:config.clientSecret})},fetcher);
}
export function get(path,token,fetcher=fetch){
  if(!/^\/(?:users\/me|items\/MCO\d{5,20}(?:\/sale_price\?context=channel_marketplace)?)$/.test(path)) throw new Error('Ruta fuera de la lista de lectura permitida');
  return request(path,{method:'GET',headers:{Authorization:'Bearer '+token,Accept:'application/json'}},fetcher);
}
export async function readListing(id,token,fetcher=fetch){
  const item=await get('/items/'+id,token,fetcher);
  const price=await get('/items/'+id+'/sale_price?context=channel_marketplace',token,fetcher);
  return normalizePrice(item,price,id);
}
export function validateTokens(t){
  if(typeof t.access_token!=='string'||!t.access_token||typeof t.refresh_token!=='string'||!t.refresh_token||!Number.isFinite(Number(t.expires_in))||Number(t.expires_in)<=0||!t.user_id) throw new Error('Respuesta OAuth incompleta');
  return {access_token:t.access_token,refresh_token:t.refresh_token,user_id:String(t.user_id),expires_at:Date.now()+Number(t.expires_in)*1000};
}
