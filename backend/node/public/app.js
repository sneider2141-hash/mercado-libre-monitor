const $=s=>document.querySelector(s);
const money=n=>n==null?'—':Number(n).toLocaleString('es-CO',{style:'currency',currency:'COP',maximumFractionDigits:2});
const date=d=>d?new Date(d).toLocaleString('es-CO',{timeZone:'America/Bogota'}):'Pendiente';
function cell(row,value){const c=row.insertCell();c.textContent=value;return c;}
function btn(text,callback,cls='secondary'){const b=document.createElement('button');b.type='button';b.textContent=text;b.className=cls;b.onclick=callback;return b;}
async function api(path,method='GET',data){
  const r=await fetch(path,{method,headers:{'Content-Type':'application/json'},...(data?{body:JSON.stringify(data)}:{})});
  const b=await r.json();if(!r.ok)throw new Error(b.error||'No se pudo completar la solicitud');return b;
}
function message(text,error=false){$('#message').textContent=text;$('#message').className=error?'error':'';}
async function load(){
  const res=await fetch('/api/status'),s=await res.json();
  if(res.status===401){$('#login').hidden=false;$('#dashboard').hidden=true;$('#status').textContent='Sin sesión';return;}
  if(!res.ok)throw new Error(s.error||'Servidor no disponible');
  $('#login').hidden=true;$('#dashboard').hidden=false;
  $('#status').textContent=s.connected?'Autorizado':'Sin autorización';
  $('#account').textContent=s.connected?'Cuenta '+s.account.nickname+' · autorización guardada (pendiente de comprobar en cada consulta)':'Autoriza tu cuenta para consultar la API.';
  $('#add-button').disabled=!s.connected;
  const items=await api('/api/tracked');
  $('#count').textContent=items.length;$('#success').textContent=items.filter(x=>x.price!=null&&!x.last_error).length;
  $('#drops').textContent=items.filter(x=>x.price!=null&&x.previous_price!=null&&Number(x.price)<Number(x.previous_price)).length;
  $('#errors').textContent=items.filter(x=>x.last_error).length;
  $('#empty').hidden=!!items.length;$('#rows').replaceChildren();
  for(const x of items){
    const row=$('#rows').insertRow(),info=cell(row,x.title||x.item_id);
    const sub=document.createElement('small');sub.textContent=x.item_id+' · Vendedor '+(x.seller_id||'pendiente');info.append(sub);
    cell(row,money(x.price));
    const diff=x.previous_price==null||x.price==null?null:Number(x.price)-Number(x.previous_price);
    const variation=cell(row,diff==null?'—':diff===0?'Sin cambios':(diff>0?'↑ ':'↓ ')+money(Math.abs(diff)));variation.className=diff>0?'up':diff<0?'down':'';
    cell(row,date(x.checked_at));
    const action=cell(row,x.last_error||x.item_status||'En cola');if(x.last_error)action.className='error';
    const wrap=document.createElement('div');wrap.append(btn('Historial',()=>history(x)),btn('Consultar',async()=>{try{await api('/api/tracked/'+x.item_id+'/refresh','POST');message('Consulta en cola.');await load();}catch(e){message(e.message,true);}}),btn('Quitar',async()=>{if(confirm('¿Eliminar publicación y su historial?'))try{await api('/api/tracked/'+x.item_id,'DELETE');await load();}catch(e){message(e.message,true);}},'danger'));action.append(wrap);
  }
}
async function history(x){try{const rows=await api('/api/tracked/'+x.item_id+'/history');$('#history').hidden=false;$('#history-title').textContent='Historial · '+x.item_id;$('#history-rows').replaceChildren();for(const h of rows){const r=$('#history-rows').insertRow();cell(r,date(h.observed_at));cell(r,money(h.price));cell(r,money(h.regular_price));cell(r,h.item_status);}if(!rows.length){const r=$('#history-rows').insertRow();cell(r,'Sin mediciones');}$('#history').scrollIntoView({behavior:'smooth'});}catch(e){message(e.message,true);}}
$('#add').onsubmit=async e=>{e.preventDefault();try{await api('/api/tracked','POST',{item_id:$('#item').value});$('#item').value='';message('Publicación en cola. La primera consulta se ejecuta cuando el monitor esté disponible.');await load();}catch(e){message(e.message,true);}};
$('#reload').onclick=()=>load().catch(e=>message(e.message,true));$('#close-history').onclick=()=>$('#history').hidden=true;
const q=new URLSearchParams(location.search);
if(q.get('login')==='error')$('#login-error').textContent='Contraseña incorrecta.';
if(q.get('oauth'))message(q.get('oauth')==='ok'?'Autorización guardada.':'No se completó la autorización. Revisa la URI y la cuenta e inténtalo de nuevo.',q.get('oauth')!=='ok');
if(location.search)historyReplace();
function historyReplace(){window.history.replaceState({},'',location.pathname);}
load().catch(e=>{$('#status').textContent='Servidor no disponible';message(e.message,true);});
setInterval(()=>load().catch(()=>{}),15000);
