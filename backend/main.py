import base64, hashlib, secrets, time, json, getpass, webbrowser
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
    r=page('<p>Usa únicamente una cuenta de prueba.</p><form method="post" action="/connect"><button>Conectar Mercado Libre</button></form><form method="post" action="/identity"><button>Consultar cuenta conectada</button></form>')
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
if __name__=="__main__":
    secret=getpass.getpass("Client Secret (no se muestra): ").strip()
    if not secret: raise SystemExit("Client Secret requerido")
    url="http://127.0.0.1:8765/?setup="+session
    print("Abre esta dirección solo en tu navegador local:",url)
    from threading import Timer
    Timer(1.5,lambda:webbrowser.open(url)).start()
    uvicorn.run(app,host="127.0.0.1",port=8765,access_log=False)
