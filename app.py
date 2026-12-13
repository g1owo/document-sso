import os, secrets, json, hashlib, base64
from pathlib import Path
from urllib.parse import urlencode
from flask import Flask, session, redirect, request, render_template_string, abort
from authlib.integrations.flask_client import OAuth
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
role=os.environ['ROLE']; port=5001 if role=='a' else 5002
client='service-'+role
issuer='http://localhost:8080/realms/document-sso'
internal='http://keycloak:8080/realms/document-sso'
app=Flask(__name__); app.secret_key=secrets.token_hex(32)
app.config.update(SESSION_COOKIE_NAME='session_'+role, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', MAX_CONTENT_LENGTH=1024*1024)
oauth=OAuth(app)
# Explicit endpoints keep browser redirects public and token/JWKS requests internal.
oauth.register('kc',client_id=client,client_secret='local-demo-secret-'+role,authorize_url=issuer+'/protocol/openid-connect/auth',access_token_url=internal+'/protocol/openid-connect/token',issuer=issuer,jwks_uri=internal+'/protocol/openid-connect/certs',client_kwargs={'scope':'openid profile email','code_challenge_method':'S256','token_endpoint_auth_method':'client_secret_basic'},id_token_signing_alg_values_supported=['RS256'])
private_path=Path('/keys/private.pem'); public_path=Path('/publickeys/public.pem')
if role=='a':
 if not private_path.exists():
  key=ec.generate_private_key(ec.SECP256R1())
  private_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())); private_path.chmod(0o600)
 key=serialization.load_pem_private_key(private_path.read_bytes(),password=None)
 public_path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
HTML='''<!doctype html><html lang="ko"><meta charset="utf-8"><title>Document SSO | {{role|upper}}</title><style>body{background:#f2f5f9;font:16px system-ui;color:#18283d;margin:0}header{background:#18283d;color:white;padding:22px 8%;font-weight:bold}main{max-width:850px;margin:45px auto;background:white;padding:36px;border-radius:14px;box-shadow:0 6px 24px #20304015}h1{margin-top:0}a,button{display:inline-block;background:#2459a6;color:white;padding:10px 17px;border:0;border-radius:6px;text-decoration:none;font:inherit;cursor:pointer}textarea{width:100%;box-sizing:border-box;height:150px;padding:12px;margin:12px 0;font:15px monospace}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eef2f8;padding:16px}small{color:#66758a}.result{padding:16px;background:#e9f0fa;border-radius:8px;margin:20px 0}</style><header>DOCUMENT SSO · SERVICE {{role|upper}}</header><main><small>Keycloak / OpenID Connect / ECDSA P-256 / SHA-256</small><h1>{{title}}</h1>{% if not user %}<p>통합 인증 후 서비스를 이용할 수 있습니다.</p><a href="/login">Keycloak 로그인</a>{% else %}<p>인증 사용자: <b>{{user}}</b> · Client: service-{{role}}</p><a href="{{other}}">서비스 {{'B' if role=='a' else 'A'}} 이동</a> <a href="/logout">통합 로그아웃</a><hr><form method="post" action="/operate"><input type="hidden" name="csrf" value="{{csrf}}"><label>{{'서명할 문서 내용' if role=='a' else '서명 패키지 JSON (서비스 A 결과 붙여넣기)'}}</label><textarea name="data" required>{{data}}</textarea><button>{{'전자서명 생성' if role=='a' else '전자서명 검증'}}</button></form>{% if result %}<div class="result"><b>{{result}}</b><pre>{{detail}}</pre></div>{% endif %}{% endif %}</main></html>'''
def page(data='',result='',detail=''):
 return render_template_string(HTML,role=role,title='전자문서 서명' if role=='a' else '전자문서 검증',user=session.get('user'),other='http://localhost:'+str(5002 if role=='a' else 5001),csrf=session.get('csrf'),data=data,result=result,detail=detail)
@app.get('/')
def home(): return page()
@app.get('/login')
def login(): return oauth.kc.authorize_redirect(f'http://localhost:{port}/callback')
@app.get('/callback')
def callback():
 token=oauth.kc.authorize_access_token(); user=token['userinfo']; session.clear(); session['user']=user.get('preferred_username',user['sub']); session['sub']=user['sub']; session['csrf']=secrets.token_urlsafe(24); return redirect('/')
@app.get('/logout')
def logout():
 session.clear(); return redirect(issuer+'/protocol/openid-connect/logout?'+urlencode({'client_id':client,'post_logout_redirect_uri':f'http://localhost:{port}/'}))
@app.post('/operate')
def operate():
 if not session.get('user'): return redirect('/login')
 if not secrets.compare_digest(request.form.get('csrf',''),session['csrf']): abort(403)
 data=request.form.get('data','')
 if role=='a':
  payload={'document':data,'signer':session['user']}; raw=json.dumps(payload,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode(); signature=key.sign(raw,ec.ECDSA(hashes.SHA256())); package={**payload,'signature':base64.b64encode(signature).decode()}; return page(data,'전자서명 생성 성공 · SHA-256: '+hashlib.sha256(raw).hexdigest(),json.dumps(package,ensure_ascii=False,indent=2))
 try:
  p=json.loads(data); payload={'document':p['document'],'signer':p['signer']}; assert all(isinstance(x,str) for x in payload.values()); raw=json.dumps(payload,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode(); pub=serialization.load_pem_public_key(public_path.read_bytes()); pub.verify(base64.b64decode(p['signature'],validate=True),raw,ec.ECDSA(hashes.SHA256())); return page(data,'검증 성공 — 서명 유효','서명자: '+p['signer']+'\nSHA-256: '+hashlib.sha256(raw).hexdigest())
 except InvalidSignature: return page(data,'검증 실패 — 서명 불일치','문서 또는 서명 데이터가 변경되었을 수 있습니다.')
 except (ValueError,KeyError,TypeError,AssertionError,OSError): return page(data,'검증 실패 — 입력 또는 키 오류','서비스 A의 서명 패키지 전체를 입력하세요.')
if __name__=='__main__': app.run(host='0.0.0.0',port=5000)
