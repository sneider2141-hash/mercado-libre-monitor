# Backend local Windows 11
Python 3.11 o 3.12. En PowerShell, dentro de backend:
```
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```
Introduce el Client Secret en la consola (no se muestra). El navegador abre la interfaz local. Conecta una cuenta de prueba. Copia la URL de retorno completa y pégala exclusivamente en la interfaz local. El retorno HTTPS registrado debe coincidir con callback.html. El código usa PKCE S256 y state de un solo uso; el intercambio ocurre localmente. Los tokens se guardan mediante keyring en el administrador de credenciales de Windows; la renovación se realiza al consultar la identidad si está próxima la expiración. No se modifican publicaciones. No expongas el puerto ni compartas URLs de autorización. Prototipo de un solo usuario, sin pruebas reales todavía. Para borrar tokens locales usa el administrador de credenciales de Windows y revoca el acceso desde Mercado Libre.
