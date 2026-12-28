import base64, hashlib, secrets, time, json, getpass, webbrowser, re, math
from urllib.parse import urlencode, urlsplit, parse_qs
import httpx, keyring, uvicorn
from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from html import escape
from threading import Lock
APP_ID="3391562909400443"
REDIRECT="https://sneider2141-hash.github.io/mercado-libre-monitor/callback.html"
SERVICE="MonitorPreciosMCO"
app=FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
pending={}
lock=Lock()
secret=""
session=secrets.token_urlsafe(32)
csrf=secrets.token_urlsafe(32)
def page(body):
    body=body.replace('<form method="post"', '<form method="post"').replace('</form>', '<input type="hidden" name="csrf_token" value="'+csrf+'"></form>')
    return HTMLResponse('<meta charset="utf-8"><title>MonitorPrecios MCO</title><h1>MonitorPrecios MCO — local</h1>'+body,headers={"Cache-Control":"no-store","Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'none'; form-action 'self'; frame-ancestors 'none'"})
def allowed(request):
    return request.cookies.get("local_session")==session and request.headers.get("host")=="127.0.0.1:8765"
@app.get("/")
def home(request:Request, setup:str=""):
    if not allowed(request) and not secrets.compare_digest(setup,session):
        return page("Abre la dirección que aparece al iniciar el programa.")
    r=page('<p>Usa únicamente una cuenta de prueba.</p><form method="post" action="/connect"><button>Conectar Mercado Libre</button></form><form method="post" action="/identity"><button>Consultar cuenta conectada</button></form><hr><h2>Consultar precio de una publicación</h2><p>Ingresa un ID MCO o un enlace individual de Mercado Libre Colombia.</p><form method="post" action="/price"><input name="publication" required maxlength="2048" autocomplete="off" placeholder="MCO123456789"><button name="mode" value="price_only">Consultar solo precio (API oficial)</button> <button name="mode" value="full">Consultar datos y precio</button></form>')
    r.set_cookie("local_session",session,httponly=True,samesite="strict")
    if setup: return RedirectResponseWithCookie()
    return r
def RedirectResponseWithCookie():
    r=RedirectResponse("/",303,headers={"Cache-Control":"no-store","Referrer-Policy":"no-referrer"})
    r.set_cookie("local_session",session,httponly=True,samesite="strict")
    return r
def post_allowed(request, csrf_token):
    return allowed(request) and secrets.compare_digest(csrf_token,csrf)
@app.post("/connect")
def connect(request:Request,csrf_token:str=Form("")):
    if not post_allowed(request,csrf_token): return page("Solicitud no autorizada.")
    state=secrets.token_urlsafe(32); verifier=secrets.token_urlsafe(64)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    with lock:
        pending.clear(); pending[state]=(verifier,time.monotonic()+600)
    url="https://auth.mercadolibre.com.co/authorization?"+urlencode(dict(response_type="code",client_id=APP_ID,redirect_uri=REDIRECT,state=state,code_challenge=challenge,code_challenge_method="S256"))
    return page('<p><a target="_blank" rel="noopener noreferrer" href="'+escape(url,quote=True)+'">Autorizar en Mercado Libre</a></p><p>Copia la URL completa de retorno desde la barra del navegador y pégala aquí. No la compartas.</p><form method="post" action="/finish"><input name="return_url" type="password" required autocomplete="off"><button>Completar conexión</button></form>')
def token(data):
    r=httpx.post("https://api.mercadolibre.com/oauth/token",data={**data,"client_id":APP_ID,"client_secret":secret},timeout=20)
    r.raise_for_status()
    t=r.json()
    if not t.get("access_token") or not t.get("refresh_token"): raise ValueError("Tokens incompletos")
    t["expires_at"]=time.time()+int(t["expires_in"])
    keyring.set_password(SERVICE,"tokens",json.dumps(t))
    return t
@app.post("/finish")
def finish(request:Request,return_url:str=Form(...),csrf_token:str=Form("")):
    if not post_allowed(request,csrf_token): return page("Solicitud no autorizada.")
    try:
        u=urlsplit(return_url.strip()); expected=urlsplit(REDIRECT)
        if (u.scheme,u.netloc,u.path)!=(expected.scheme,expected.netloc,expected.path): raise ValueError()
        q=parse_qs(u.query); state=q["state"][0]; code=q["code"][0]
        with lock:
            verifier,expiry=pending.pop(state)
            if time.monotonic()>expiry: raise ValueError()
            token(dict(grant_type="authorization_code",code=code,redirect_uri=REDIRECT,code_verifier=verifier))
        return page('Conexión completada. <a href="/">Volver</a>')
    except Exception:
        return page('No se completó la autorización. Inicia un intento nuevo. <a href="/">Volver</a>')
@app.post("/identity")
def identity(request:Request,csrf_token:str=Form("")):
    if not post_allowed(request,csrf_token): return page("Solicitud no autorizada.")
    try:
        with lock:
            t=json.loads(keyring.get_password(SERVICE,"tokens") or "{}")
            if time.time()+60>=t.get("expires_at",0):
                t=token(dict(grant_type="refresh_token",refresh_token=t["refresh_token"]))
            r=httpx.get("https://api.mercadolibre.com/users/me",headers={"Authorization":"Bearer "+t["access_token"]},timeout=20)
            r.raise_for_status(); data=r.json()
        return page("Cuenta conectada: "+escape(str(data.get("nickname","")))+" — ID "+escape(str(data.get("id","")))+' <a href="/">Volver</a>')
    except Exception:
        return page('No se pudo consultar la cuenta. Comprueba la conexión o vuelve a autorizar. <a href="/">Volver</a>')

def publication_id(value):
    value=value.strip()
    match=re.fullmatch(r"MCO-?(\d{5,20})",value,re.I)
    if match: return "MCO"+match.group(1)
    try:
        u=urlsplit(value)
        host=u.hostname or ""
        if u.scheme!="https" or not (host=="mercadolibre.com.co" or host.endswith(".mercadolibre.com.co")): return None
        for part in (u.query,u.fragment):
            wid=parse_qs(part).get("wid",[""])[0]
            match=re.fullmatch(r"MCO-?(\d{5,20})",wid,re.I)
            if match: return "MCO"+match.group(1)
        match=re.search(r"(?:^|/)MCO-(\d{5,20})(?:-|/|$)",u.path,re.I)
        if match: return "MCO"+match.group(1)
    except ValueError:
        pass
    return None

def read_price(item_id,only_price=False):
    # Only read the official listing and marketplace sale-price endpoints.
    with lock:
        t=json.loads(keyring.get_password(SERVICE,"tokens") or "{}")
        if not t.get("refresh_token"): raise ValueError("No hay autorización guardada")
        if time.time()+60>=t.get("expires_at",0):
            t=token(dict(grant_type="refresh_token",refresh_token=t["refresh_token"]))
        def fetch(path):
            nonlocal t
            r=httpx.get("https://api.mercadolibre.com"+path,headers={"Authorization":"Bearer "+t["access_token"]},timeout=20,follow_redirects=False)
            if r.status_code==401:
                t=token(dict(grant_type="refresh_token",refresh_token=t["refresh_token"]))
                r=httpx.get("https://api.mercadolibre.com"+path,headers={"Authorization":"Bearer "+t["access_token"]},timeout=20,follow_redirects=False)
            r.raise_for_status()
            return r.json()
        item={}
        if not only_price:
            item=fetch("/items/"+item_id)
            if item.get("id")!=item_id or item.get("site_id","MCO")!="MCO":
                raise ValueError("Publicación no corresponde al ID solicitado")
        price=fetch("/items/"+item_id+"/sale_price?context=channel_marketplace")
    amount=price.get("amount")
    if isinstance(amount,bool) or not isinstance(amount,(int,float)) or not math.isfinite(amount) or amount<0 or price.get("currency_id")!="COP":
        raise ValueError("No se obtuvo un precio COP válido")
    return item,price

def cop(value):
    if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(value) or value<0:
        return "No disponible"
    return "$ "+format(value,",.2f").replace(",","X").replace(".",",").replace("X",".")+" COP"

@app.post("/price")
def price_lookup(request:Request,publication:str=Form(...),csrf_token:str=Form(""),mode:str=Form("full")):
    if not post_allowed(request,csrf_token): return page("Solicitud no autorizada.")
    item_id=publication_id(publication) if len(publication)<=2048 else None
    back=' <p><a href="/">Volver</a></p>'
    if not item_id:
        return page("ID inválido. Usa un ID de publicación MCO o enlace individual; las páginas de catálogo necesitan el ID de la publicación."+back)
    try:
        if mode not in ("price_only","full"): return page("Modo inválido."+back)
        item,price=read_price(item_id,only_price=(mode=="price_only"))
        if mode=="price_only":
            return page("<h2>Precio de venta de Mercado Libre</h2><p>Publicación: "+escape(item_id)+"</p><p><strong>Precio: "+escape(cop(price["amount"]))+"</strong></p><p>Precio regular: "+escape(cop(price.get("regular_amount")))+"</p><p>Fuente: API oficial sale_price (contexto marketplace). Sin datos privados de vendedor ni promociones; no incluye necesariamente envío.</p>"+back)
        return page("<h2>Precio real de Mercado Libre</h2><p><strong>"+escape(str(item.get("title",item_id)))+"</strong></p><p>Publicación: "+escape(item_id)+"</p><p>Vendedor ID: "+escape(str(item.get("seller_id","No disponible")))+"</p><p>Estado: "+escape(str(item.get("status","No disponible")))+"</p><p><strong>Precio de venta: "+escape(cop(price["amount"]))+"</strong></p><p>Precio regular: "+escape(cop(price.get("regular_amount")))+"</p><p>Contexto marketplace; no incluye necesariamente envío o beneficios personalizados.</p>"+back)
    except httpx.HTTPStatusError as e:
        status=e.response.status_code
        messages={400:"Solicitud rechazada por Mercado Libre.",401:"Autorización inválida. Vuelve a conectar la cuenta.",403:"Mercado Libre no autorizó el acceso a este recurso.",404:"Publicación o precio no disponible.",429:"Límite de consultas alcanzado. Espera antes de reintentar."}
        # Show the exact failed read stage plus non-secret machine-readable error codes.
        path=e.request.url.path
        if path=="/oauth/token":
            stage="Renovación de autorización (OAuth)"
        elif path=="/items/"+item_id+"/sale_price":
            stage="Precio de venta (/sale_price)"
        elif path=="/items/"+item_id:
            stage="Datos de la publicación (/items)"
        else:
            stage="Solicitud a Mercado Libre"
        codes=[]
        try:
            payload=e.response.json()
            for field in ("code","error","blocked_by"):
                val=payload.get(field) if isinstance(payload,dict) else None
                if isinstance(val,str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}",val):
                    codes.append(field+": "+val)
        except Exception:
            pass
        detail="<p>ID detectado: <strong>"+escape(item_id)+"</strong></p><p>Etapa: <strong>"+escape(stage)+"</strong></p>"
        if codes: detail+="<p>Diagnóstico de API: "+escape(" / ".join(codes))+"</p>"
        if status==403: detail+="<p>Revisa el permiso de lectura de Publicación y sincronización y prueba una publicación propia. Si el recurso solicita permisos adicionales, respeta la restricción.</p>"
        return page("<h2>HTTP "+str(status)+" — "+messages.get(status,"La API no pudo completar la consulta.")+"</h2>"+detail+back)
    except Exception:
        return page("No se obtuvo un precio válido. Verifica la conexión y la autorización."+back)

if __name__=="__main__":
    secret=getpass.getpass("Client Secret (no se muestra): ").strip()
    if not secret: raise SystemExit("Client Secret requerido")
    url="http://127.0.0.1:8765/?setup="+session
    print("Abre esta dirección solo en tu navegador local:",url)
    from threading import Timer
    Timer(1.5,lambda:webbrowser.open(url)).start()
    uvicorn.run(app,host="127.0.0.1",port=8765,access_log=False)
