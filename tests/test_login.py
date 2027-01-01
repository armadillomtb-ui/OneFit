"""Username and password sign-in."""
from fastapi.testclient import TestClient

from src.web import app as web


def test_login(monkeypatch):
    monkeypatch.setattr(web, 'LOGIN_USER', 'rider')
    monkeypatch.setattr(web, 'LOGIN_PASSWORD', 'test-password')
    monkeypatch.setattr(web, 'SHARED_SECRET', '')
    monkeypatch.setattr(web.time, 'sleep', lambda _: None)
    client = TestClient(web.app, follow_redirects=False)

    assert client.get('/').headers['location'] == '/login'
    assert client.get('/api/config').status_code == 401
    wrong = client.post('/login', data={'username': 'rider', 'password': 'nope'})
    assert wrong.headers['location'] == '/login?failed=1'
    assert client.get('/api/config').status_code == 401

    client.post('/login', data={'username': 'rider', 'password': 'test-password'})
    assert client.get('/api/config').status_code == 200
    client.post('/logout')
    assert client.get('/api/config').status_code == 401

    client.cookies.set(web.LOGIN_COOKIE, '9999999999.forged')
    assert client.get('/api/config').status_code == 401


def test_no_login_when_unset(monkeypatch):
    monkeypatch.setattr(web, 'LOGIN_PASSWORD', '')
    assert TestClient(web.app).get('/api/config').status_code == 200
