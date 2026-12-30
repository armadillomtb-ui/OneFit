"""Each browser only sees its own fits."""
import base64
import hashlib
import hmac
import json
import time

from fastapi.testclient import TestClient

from src.web import app as web

ALICE = {'X-Fit-Key': 'a' * 32}
BOB = {'X-Fit-Key': 'b' * 32}


def test_fits_are_private(tmp_path, monkeypatch):
    monkeypatch.setattr(web, 'SESSIONS_DIR', str(tmp_path))
    (tmp_path / 'fit1').mkdir()
    (tmp_path / 'fit1' / 'result.json').write_text(json.dumps(
        {'id': 'fit1', 'owner': web._owner(ALICE['X-Fit-Key'])}))
    client = TestClient(web.app)

    assert [s['id'] for s in client.get('/api/sessions', headers=ALICE).json()['sessions']] == ['fit1']
    assert 'owner' not in client.get('/api/sessions/fit1', headers=ALICE).json()
    for other in (BOB, {}):
        assert client.get('/api/sessions', headers=other).json()['sessions'] == []
        assert client.get('/api/sessions/fit1', headers=other).status_code == 404
        assert client.delete('/api/sessions/fit1', headers=other).status_code == 404
    assert client.delete('/api/sessions/fit1', headers=ALICE).status_code == 200


def test_signed_in_user_token(monkeypatch):
    monkeypatch.setattr(web, 'SHARED_SECRET', 'test-secret')

    def token(sub, ttl=60, secret='test-secret'):
        payload = base64.urlsafe_b64encode(json.dumps({'sub': sub, 'exp': time.time() + ttl}).encode()).decode().rstrip('=')
        return f"{payload}.{hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()}"

    assert web._owner(token('u1')) == web._owner(token('u1', ttl=120))
    assert web._owner(token('u1')) != web._owner(token('u2'))
    for bad in (token('u1', ttl=-1), token('u1', secret='wrong'), 'a' * 32, 'x.é', None):
        assert web._owner(bad) is None
