"""Exercise real FastAPI routing and CORS without starting PostgreSQL or Google."""
import os
import subprocess
import sys
import unittest
from pathlib import Path

FIXTURE = """
from unittest.mock import patch
from fastapi.testclient import TestClient
import app
from app_origins import LEGACY_ORIGIN, FOREWORD_ORIGIN, FOREWORD_REDIRECT
from google_oidc import Start, Link, Finish
import os

c=TestClient(app.app)
path="/api/auth/google/"
def preflight(origin):
    return c.options(path+"start",headers={"Origin":origin,"Access-Control-Request-Method":"POST",
        "Access-Control-Request-Headers":"Content-Type"})
for origin in (LEGACY_ORIGIN,FOREWORD_ORIGIN):
    r=preflight(origin)
    assert r.status_code==200 and r.headers["Access-Control-Allow-Origin"]==origin, r.text
r=preflight("https://foreword.vercel.app.evil")
assert r.status_code==400 and "Access-Control-Allow-Origin" not in r.headers,r.text
for origin,enabled in [(LEGACY_ORIGIN,True),(FOREWORD_ORIGIN,False),(None,True)]:
    r=c.get(path+"status",headers={"Origin":origin} if origin else {})
    assert r.status_code==200 and r.json()=={"enabled":enabled},r.text
os.environ["GOOGLE_FOREWORD_REDIRECT_URI"]=FOREWORD_REDIRECT
r=c.get(path+"status",headers={"Origin":FOREWORD_ORIGIN})
assert r.status_code==200 and r.json()=={"enabled":True},r.text
assert r.headers["Cache-Control"]=="no-store"
browser="b"*64
account={"id":"fixture","username":"fixture","session":"fixture"}
app.app.dependency_overrides[app.account]=lambda:account
with patch.object(app,"Google") as g:
    instance=g.return_value
    instance.start.return_value={"ok":True}
    instance.finish.return_value={"ok":True}
    for origin in (LEGACY_ORIGIN,FOREWORD_ORIGIN,None):
        h={"Origin":origin} if origin else {}
        for endpoint,data in (("start",{"browser":browser}),
            ("link",{"browser":browser,"password":"fixture-password"}),
            ("finish",{"browser":browser,"state":"s"*43,"code":"fixture-code"})):
            r=c.post(path+endpoint,json=data,headers=h)
            assert r.status_code==200,r.text
            method=instance.finish if endpoint=="finish" else instance.start
            assert method.call_args.kwargs=={"origin":origin},method.call_args
            req=method.call_args.args[0]
            assert isinstance(req,{"start":Start,"link":Link,"finish":Finish}[endpoint])
            if endpoint=="link":assert method.call_args.args[1]==account
    instance.reset_mock()
    r=c.post(path+"start",json={"browser":browser},headers={"Origin":"https://foreword.vercel.app.evil"})
    assert r.status_code==403,r.text
    r=c.post(path+"start",content="{}",headers={"Origin":FOREWORD_ORIGIN,"Content-Type":"text/plain"})
    assert r.status_code==403,r.text
    instance.start.assert_not_called()
"""

class GoogleHTTPTests(unittest.TestCase):
    def test_actual_routes_and_cors(self):
        root=Path(__file__).resolve().parents[1]
        env=dict(os.environ,APP_ORIGINS="* https://ai-video-creator-pearl.vercel.app",
                 GOOGLE_CLIENT_ID="fixture.apps.googleusercontent.com",
                 GOOGLE_CLIENT_SECRET="fixture-secret",
                 GOOGLE_REDIRECT_URI="https://ai-video-creator-pearl.vercel.app/oauth-google.html",
                 GOOGLE_FOREWORD_REDIRECT_URI="")
        result=subprocess.run([sys.executable,"-c",FIXTURE],cwd=root,env=env,capture_output=True,text=True,timeout=20)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

if __name__=="__main__":unittest.main()
