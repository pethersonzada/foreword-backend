"""Offline Google OAuth transaction transport tests; no provider or DB credentials."""
import hashlib
import os
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from fastapi import HTTPException
from app_origins import (
    FOREWORD_ORIGIN, FOREWORD_REDIRECT, LEGACY_ORIGIN, LEGACY_REDIRECT,
    app_origins, google_redirect, oauth_state_digest,
)
import google_oidc as oidc

BROWSER = "b" * 64
STATE = "s" * 43
ENV = {
    "GOOGLE_CLIENT_ID": "fixture.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": "fixture-secret",
    "GOOGLE_REDIRECT_URI": LEGACY_REDIRECT,
    "GOOGLE_FOREWORD_REDIRECT_URI": FOREWORD_REDIRECT,
}

class OAuthDB:
    """Model only transaction SQL, with single-use DELETE RETURNING."""
    def __init__(self):
        self.transactions = {}
        self.result = None
    def __enter__(self): return self
    def __exit__(self,*args): return False
    def execute(self, sql, params=()):
        self.result = None
        if sql.startswith("SELECT count(*) FROM oauth_transactions"):
            self.result = (len(self.transactions),)
        elif sql.startswith("INSERT INTO oauth_transactions"):
            self.transactions[(params[0],params[1])] = tuple(params[2:])
        elif sql.startswith("DELETE FROM oauth_transactions WHERE state_hash"):
            self.result = self.transactions.pop(tuple(params), None)
        return self
    def fetchone(self): return self.result

class RedirectTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, ENV, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.db = OAuthDB()
        self.google = oidc.Google(lambda:self.db)
        self.google.accounts.rate = lambda _:None
    def test_explicit_origin_alias_preserves_native_and_never_wildcard(self):
        self.assertEqual(app_origins(f"* {LEGACY_ORIGIN} https://localhost {LEGACY_ORIGIN}"),
                         [LEGACY_ORIGIN,"https://localhost",FOREWORD_ORIGIN])
        self.assertEqual(app_origins("*"),[])
        self.assertEqual(app_origins(FOREWORD_ORIGIN),[FOREWORD_ORIGIN])
    def test_new_callback_opt_in_is_exact(self):
        self.assertEqual(google_redirect(FOREWORD_ORIGIN,LEGACY_REDIRECT,FOREWORD_REDIRECT),FOREWORD_REDIRECT)
        for malformed in ("",FOREWORD_REDIRECT+"/",FOREWORD_REDIRECT+"?x=1","https://foreword.vercel.app.evil/oauth-google.html"):
            with self.subTest(malformed=malformed):
                with self.assertRaises(ValueError):
                    google_redirect(FOREWORD_ORIGIN,LEGACY_REDIRECT,malformed)
    def test_new_domain_disabled_without_second_uri_legacy_still_works(self):
        del os.environ["GOOGLE_FOREWORD_REDIRECT_URI"]
        self.assertFalse(oidc.available(FOREWORD_ORIGIN))
        self.assertTrue(oidc.available(LEGACY_ORIGIN))
        self.assertTrue(oidc.available())
        with self.assertRaises(HTTPException) as ctx:
            self.google.start(oidc.Start(browser=BROWSER),origin=FOREWORD_ORIGIN)
        self.assertEqual(ctx.exception.status_code,503)
        self.assertFalse(self.db.transactions)
    def test_native_and_legacy_start_keep_old_hash_and_redirect(self):
        for origin in (None,LEGACY_ORIGIN,"https://localhost"):
            result=self.google.start(oidc.Start(browser=BROWSER),origin=origin)
            parsed=parse_qs(urlparse(result["url"]).query)
            self.assertEqual(parsed["redirect_uri"],[LEGACY_REDIRECT])
            self.assertIn((oidc.digest(result["state"]),oidc.digest(BROWSER)), self.db.transactions)
    def test_foreword_start_with_pkce_nonce_and_state_binding(self):
        result=self.google.start(oidc.Start(browser=BROWSER),origin=FOREWORD_ORIGIN)
        parsed=parse_qs(urlparse(result["url"]).query)
        self.assertEqual(parsed["redirect_uri"],[FOREWORD_REDIRECT])
        key=oauth_state_digest(result["state"],FOREWORD_REDIRECT),oidc.digest(BROWSER)
        nonce,verifier,*_=self.db.transactions[key]
        self.assertEqual(parsed["state"],[result["state"]])
        self.assertEqual(parsed["nonce"],[nonce])
        self.assertEqual(parsed["code_challenge_method"],["S256"])
        self.assertEqual(parsed["code_challenge"],[oidc.b64(hashlib.sha256(verifier.encode()).digest())])
        self.assertNotIn((oidc.digest(result["state"]),oidc.digest(BROWSER)),self.db.transactions)
    def test_cross_redirect_and_wrong_browser_do_not_consume(self):
        result=self.google.start(oidc.Start(browser=BROWSER),origin=FOREWORD_ORIGIN)
        req=oidc.Finish(browser=BROWSER,state=result["state"],code="fixture-code")
        wrong=oidc.Finish(browser="w"*64,state=result["state"],code="fixture-code")
        with patch.object(oidc,"exchange") as exchange:
            for request,origin in [(req,LEGACY_ORIGIN),(req,None),(wrong,FOREWORD_ORIGIN)]:
                with self.assertRaises(HTTPException) as ctx:
                    self.google.finish(request,origin=origin)
                self.assertEqual(ctx.exception.status_code,401)
            exchange.assert_not_called()
            self.assertEqual(len(self.db.transactions),1)
    def test_successful_lookup_uses_start_redirect_and_consumes_before_exchange(self):
        result=self.google.start(oidc.Start(browser=BROWSER),origin=FOREWORD_ORIGIN)
        req=oidc.Finish(browser=BROWSER,state=result["state"],code="fixture-code")
        row=next(iter(self.db.transactions.values()))
        with patch.object(oidc,"exchange",side_effect=oidc.invalid()) as exchange:
            with self.assertRaises(HTTPException):
                self.google.finish(req,origin=FOREWORD_ORIGIN)
            self.assertFalse(self.db.transactions)
            exchange.assert_called_once_with("fixture-code",row[1],row[0],
                (ENV["GOOGLE_CLIENT_ID"],ENV["GOOGLE_CLIENT_SECRET"],FOREWORD_REDIRECT))
            with self.assertRaises(HTTPException):
                self.google.finish(req,origin=FOREWORD_ORIGIN)
            self.assertEqual(exchange.call_count,1)
    def test_in_flight_legacy_transaction_survives_upgrade(self):
        self.db.transactions[(oidc.digest(STATE),oidc.digest(BROWSER))]=("nonce","verifier","login",None,None)
        req=oidc.Finish(browser=BROWSER,state=STATE,code="fixture-code")
        with patch.object(oidc,"exchange",side_effect=oidc.invalid()) as exchange:
            with self.assertRaises(HTTPException):
                self.google.finish(req,origin=FOREWORD_ORIGIN)
            exchange.assert_not_called()
            with self.assertRaises(HTTPException):
                self.google.finish(req,origin=LEGACY_ORIGIN)
            exchange.assert_called_once_with("fixture-code","verifier","nonce",
                (ENV["GOOGLE_CLIENT_ID"],ENV["GOOGLE_CLIENT_SECRET"],LEGACY_REDIRECT))
    def test_state_digest_rejects_noncanonical_and_unknown_redirect(self):
        for state in ("x"*42,"x"*44,"x"*42+"\0","x"*42+"/"):
            with self.assertRaises(ValueError):oauth_state_digest(state,LEGACY_REDIRECT)
        with self.assertRaises(ValueError):oauth_state_digest(STATE,"https://example.com/oauth")
        self.assertNotEqual(oauth_state_digest(STATE,FOREWORD_REDIRECT),oauth_state_digest(STATE,LEGACY_REDIRECT))
    def test_token_request_uses_same_snapshot_even_if_environment_changes(self):
        config=oidc.config(FOREWORD_ORIGIN)
        del os.environ["GOOGLE_FOREWORD_REDIRECT_URI"]
        with patch.object(oidc.httpx,"Client") as factory, patch.object(oidc,"validate_id_token",return_value=("subject","email","name","")):
            client=factory.return_value.__enter__.return_value
            client.post.return_value.status_code=200
            client.post.return_value.json.return_value={"id_token":"fixture-id-token"}
            client.get.return_value.json.return_value={"keys":[]}
            oidc.exchange("fixture-code","verifier","nonce",config)
            self.assertEqual(client.post.call_args.kwargs["data"]["redirect_uri"],FOREWORD_REDIRECT)
            self.assertEqual(client.post.call_args.kwargs["data"]["code_verifier"],"verifier")
            self.assertFalse(factory.call_args.kwargs["follow_redirects"])
            self.assertFalse(factory.call_args.kwargs["trust_env"])

if __name__=="__main__":unittest.main()
