import { randomBytes, createHash, createHmac, createCipheriv, createDecipheriv, timingSafeEqual } from 'node:crypto';
export const random = () => randomBytes(32).toString('base64url');
export const hash = s => createHash('sha256').update(String(s)).digest();
export const equal = (a,b) => timingSafeEqual(hash(a),hash(b));
export const challenge = v => hash(v).toString('base64url');
export const seal = (value,key) => {
  const iv=randomBytes(12), cipher=createCipheriv('aes-256-gcm',hash(key),iv);
  const data=Buffer.concat([cipher.update(JSON.stringify(value)),cipher.final()]);
  return [iv,cipher.getAuthTag(),data].map(b=>b.toString('base64url')).join('.');
};
export const unseal = (value,key) => {
  const [iv,tag,data]=value.split('.').map(s=>Buffer.from(s,'base64url'));
  const d=createDecipheriv('aes-256-gcm',hash(key),iv); d.setAuthTag(tag);
  return JSON.parse(Buffer.concat([d.update(data),d.final()]).toString());
};
export const sign = (payload,key) => {
  const p=Buffer.from(JSON.stringify(payload)).toString('base64url');
  return p+'.'+createHmac('sha256',key).update(p).digest('base64url');
};
export function verify(value,key,now=Date.now()){
  try {
    const [p,s,extra]=value.split('.');
    if(extra || !s || !equal(s,createHmac('sha256',key).update(p).digest('base64url'))) return null;
    const data=JSON.parse(Buffer.from(p,'base64url'));
    return data.exp>now && typeof data.sid==='string' ? data : null;
  } catch { return null; }
}
export function itemId(input){
  if(typeof input!=='string'||input.length>2048) return null;
  const direct=input.trim().match(/^MCO-?(\d{5,20})$/i);
  if(direct) return 'MCO'+direct[1];
  try {
    const u=new URL(input.trim());
    if(u.protocol!=='https:'||!(u.hostname==='mercadolibre.com.co'||u.hostname.endsWith('.mercadolibre.com.co'))) return null;
    // Catalog URLs may identify a product rather than an individual listing.
    const wid=u.searchParams.get('wid');
    if(wid && /^MCO-?\d{5,20}$/i.test(wid)) return itemId(wid);
    const m=u.pathname.match(/(?:^|\/)MCO-(\d{5,20})(?:-|\/|$)/i);
    return m?'MCO'+m[1]:null;
  } catch { return null; }
}
export function normalizePrice(item,price,id){
  if(item.id!==id || item.site_id!=='MCO') throw new Error('Publicación fuera de Colombia o identificador incorrecto');
  // The marketplace sale_price endpoint is authoritative, not legacy items.price.
  if(typeof price.amount!=='number'||!Number.isFinite(price.amount)||price.amount<0||price.currency_id!=='COP') throw new Error('Precio COP no disponible para esta publicación');
  return {id,title:String(item.title||id).slice(0,300),seller:String(item.seller_id||''),category:String(item.category_id||''),status:String(item.status||'unknown'),price:price.amount,regular:typeof price.regular_amount==='number'&&Number.isFinite(price.regular_amount)&&price.regular_amount>=0?price.regular_amount:null};
}
export function webhookItem(body,appId,userId){
  if(String(body?.application_id)!==String(appId)||String(body?.user_id)!==String(userId)||!['items','items_prices'].includes(body?.topic)) return null;
  const m=typeof body.resource==='string'&&body.resource.match(/^\/items\/(MCO\d{5,20})(?:\/prices)?$/);
  return m?m[1]:null;
}
