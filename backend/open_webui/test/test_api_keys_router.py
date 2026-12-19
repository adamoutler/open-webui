from __future__ import annotations

import asyncio
import atexit
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
import types
import uuid

_BACKEND_DIR = str(Path(__file__).resolve().parents[2])
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

_TEST_DATA_DIR = tempfile.mkdtemp(prefix='owui-api-keys-router-test-')
atexit.register(shutil.rmtree, _TEST_DATA_DIR, True)

os.environ.setdefault('WEBUI_SECRET_KEY', 'test-secret-key-for-api-key-router-tests')
os.environ.setdefault('DATA_DIR', _TEST_DATA_DIR)
os.environ.setdefault('VECTOR_DB', 'none')
os.environ.setdefault('ENABLE_API_KEYS', 'true')
os.environ.setdefault('USER_PERMISSIONS_FEATURES_API_KEYS', 'true')

from fastapi import Depends, FastAPI, Request
from fastapi.security import HTTPAuthorizationCredentials
import httpx
import pytest
import pytest_asyncio
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.sessions import SessionMiddleware

from open_webui.constants import ERROR_MESSAGES
from open_webui.env import CUSTOM_API_KEY_HEADER
from open_webui.events import EVENTS
from open_webui.internal.db import async_engine, get_async_db
from open_webui.models.auth_sessions import AuthSessions
from open_webui.models.auths import Auth, Auths
from open_webui.models.config import Config
from open_webui.models.users import MAX_API_KEYS_PER_USER, Users
from open_webui.routers import auths as auths_router

if 'open_webui.storage.provider' not in sys.modules:
    try:
        from open_webui.storage import provider as _storage_provider  # noqa: F401
    except ModuleNotFoundError:
        _stub_storage = types.ModuleType('open_webui.storage.provider')
        _stub_storage.Storage = object
        sys.modules['open_webui.storage.provider'] = _stub_storage

from open_webui.routers import users as users_router
from open_webui.utils.auth import (
    create_api_key,
    create_token,
    get_current_user,
    get_optional_verified_user_from_request,
)


@pytest_asyncio.fixture(scope='module', loop_scope='module')
async def _db_lifecycle():
    yield
    await asyncio.sleep(0)
    await async_engine.dispose()


def _build_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key='test-session-middleware-secret')

    @app.middleware('http')
    async def _test_middleware(request: Request, call_next):
        if request.headers.get('x-disable-api-keys-state') == 'true':
            request.state.enable_api_keys = False
        if request.headers.get('x-simulate-cookie-copy-middleware') == 'true' and 'token' in request.cookies:
            request.state.token = HTTPAuthorizationCredentials(
                scheme='Bearer', credentials=request.cookies.get('token')
            )
        return await call_next(request)

    app.include_router(auths_router.router, prefix='/api/v1/auths', tags=['auths'])
    app.include_router(users_router.router, prefix='/api/v1/users', tags=['users'])

    @app.get('/test/current-user')
    async def _test_current_user(user=Depends(get_current_user)):
        return {'id': user.id, 'role': user.role}

    @app.get('/test/optional-user')
    async def _test_optional_user(request: Request):
        user = await get_optional_verified_user_from_request(request)
        return {'user_id': user.id if user else None}

    return app


async def _create_user_and_token(
    role: str = 'user',
    email_prefix: str = 'router',
    auth_time: int | None = None,
) -> tuple[str, str, int]:
    uid = str(uuid.uuid4())
    email = f'{email_prefix}-{uid}@example.com'
    user = await Auths.insert_new_auth(
        email=email,
        password='hashed-password-placeholder',
        name=f'Router {role}',
        role=role,
    )
    assert user is not None
    now = int(time.time())
    session_row = await AuthSessions.create(
        user_id=user.id,
        data={'type': 'browser', 'name': 'Test Browser'},
        expires_at=now + 3600,
        refresh_token_id=str(uuid.uuid4()),
    )
    async with get_async_db() as session:
        auth = await session.get(Auth, user.id)
        assert auth is not None
        session_jwt = create_token(
            {
                'id': user.id,
                'sid': session_row.id,
                'typ': 'session',
                'session_stamp': auth.session_stamp,
                'auth_method': 'password',
                'auth_time': now if auth_time is None else auth_time,
            }
        )
        return user.id, session_jwt, auth.session_stamp


# ---------------------------------------------------------------------------
# Positive: Create, duplicate names, list (masked), revoke, audit events
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_create_duplicate_names_list_and_revoke_api_keys(_db_lifecycle, monkeypatch):
    app = _build_app()
    user_id, session_jwt, _ = await _create_user_and_token(role='user', email_prefix='crud')
    headers = {'Authorization': f'Bearer {session_jwt}'}

    captured_events: list[tuple[object, dict | None]] = []
    real_publish_event = auths_router.publish_event

    async def _spy_publish_event(request, event, **kwargs):
        captured_events.append((event, kwargs.get('data')))
        await real_publish_event(request, event, **kwargs)

    monkeypatch.setattr(auths_router, 'publish_event', _spy_publish_event)

    future_ts = int(time.time()) + 3600
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        r1 = await client.post('/api/v1/auths/api_keys', json={'name': 'Personal Bot'}, headers=headers)
        assert r1.status_code == 201
        assert 'no-store' in r1.headers.get('cache-control', '')
        assert r1.headers.get('pragma') == 'no-cache'
        k1 = r1.json()
        assert k1['name'] == 'Personal Bot'
        assert k1['is_expired'] is False
        assert re.fullmatch(r'sk-[0-9a-f]{64}', k1['api_key']) is not None
        assert k1['key_prefix'] == f'sk-...{k1["api_key"][-4:]}'

        # Duplicate name allowed and receives distinct id & secret
        r2 = await client.post(
            '/api/v1/auths/api_keys',
            json={'name': 'Personal Bot', 'expires_at': future_ts},
            headers=headers,
        )
        assert r2.status_code == 201
        k2 = r2.json()
        assert k2['name'] == 'Personal Bot'
        assert k2['expires_at'] == future_ts
        assert k2['id'] != k1['id']
        assert k2['api_key'] != k1['api_key']

        # List omits raw api_key and returns masked prefixes
        r_list = await client.get('/api/v1/auths/api_keys', headers=headers)
        assert r_list.status_code == 200
        listed = r_list.json()
        assert len(listed) == 2
        for entry in listed:
            assert 'api_key' not in entry
            assert 'key' not in entry
            assert entry['key_prefix'].startswith('sk-...')

        # Revoke only k1; k2 stays listed
        r_del = await client.delete(f'/api/v1/auths/api_keys/{k1["id"]}', headers=headers)
        assert r_del.status_code == 200
        assert r_del.json() is True

        r_list_after = await client.get('/api/v1/auths/api_keys', headers=headers)
        assert r_list_after.status_code == 200
        assert [entry['id'] for entry in r_list_after.json()] == [k2['id']]

    # Verify audit events include metadata and never raw api_key
    created_events = [(ev, data) for ev, data in captured_events if ev == EVENTS.AUTH_API_KEY_CREATED]
    deleted_events = [(ev, data) for ev, data in captured_events if ev == EVENTS.AUTH_API_KEY_DELETED]
    assert len(created_events) == 2
    assert created_events[0][1] == {'key_id': k1['id'], 'name': 'Personal Bot', 'expires_at': None}
    assert created_events[1][1] == {'key_id': k2['id'], 'name': 'Personal Bot', 'expires_at': future_ts}
    assert k1['api_key'] not in str(captured_events)
    assert k2['api_key'] not in str(captured_events)
    assert len(deleted_events) == 1
    assert deleted_events[0][1] == {'key_id': k1['id']}

    await asyncio.sleep(0)


# ---------------------------------------------------------------------------
# Negative: Security (API key / non-human JWT / IDOR) & Input/Quota Validation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_security_and_validation_on_multi_key_endpoints(_db_lifecycle):
    app = _build_app()
    owner_id, owner_jwt, owner_stamp = await _create_user_and_token(role='user', email_prefix='sec-owner')
    other_id, other_jwt, _ = await _create_user_and_token(role='user', email_prefix='sec-other')
    _, pending_jwt, _ = await _create_user_and_token(role='pending', email_prefix='sec-pending')

    owner_headers = {'Authorization': f'Bearer {owner_jwt}'}
    other_headers = {'Authorization': f'Bearer {other_jwt}'}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        # Create a key for owner to use as sk- bearer credential and IDOR target
        r_create = await client.post('/api/v1/auths/api_keys', json={'name': 'Seed Key'}, headers=owner_headers)
        assert r_create.status_code == 201
        seed = r_create.json()

        # API key bearer rejected on GET/POST/DELETE /api/v1/auths/api_keys (403)
        api_key_headers = {'Authorization': f'Bearer {seed["api_key"]}'}
        assert (await client.get('/api/v1/auths/api_keys', headers=api_key_headers)).status_code == 403
        assert (
            await client.post('/api/v1/auths/api_keys', json={'name': 'Escalated'}, headers=api_key_headers)
        ).status_code == 403
        assert (await client.delete(f'/api/v1/auths/api_keys/{seed["id"]}', headers=api_key_headers)).status_code == 403

        # Automation/subagent JWTs rejected (403); pending user rejected (401)
        for typ in ('automation', 'subagent'):
            non_human_jwt = create_token({'id': owner_id, 'typ': typ, 'session_stamp': owner_stamp})
            nh_headers = {'Authorization': f'Bearer {non_human_jwt}'}
            assert (await client.get('/api/v1/auths/api_keys', headers=nh_headers)).status_code == 403
            assert (
                await client.post('/api/v1/auths/api_keys', json={'name': 'Bot'}, headers=nh_headers)
            ).status_code == 403
            assert (await client.delete(f'/api/v1/auths/api_keys/{seed["id"]}', headers=nh_headers)).status_code == 403

        assert (
            await client.get('/api/v1/auths/api_keys', headers={'Authorization': f'Bearer {pending_jwt}'})
        ).status_code == 401

        # IDOR: another user deleting owner's key_id gets 404 and key remains intact
        r_idor = await client.delete(f'/api/v1/auths/api_keys/{seed["id"]}', headers=other_headers)
        assert r_idor.status_code == 404
        owner_keys = await client.get('/api/v1/auths/api_keys', headers=owner_headers)
        assert [k['id'] for k in owner_keys.json()] == [seed['id']]

        # Empty / invalid names return 422
        for bad_name in ('', '   ', 'bad\x00key', 'a' * 101):
            r_bad_name = await client.post('/api/v1/auths/api_keys', json={'name': bad_name}, headers=owner_headers)
            assert r_bad_name.status_code == 422

        # Past expires_at returns 400
        past_ts = int(time.time()) - 60
        r_past = await client.post(
            '/api/v1/auths/api_keys',
            json={'name': 'Expired On Arrival', 'expires_at': past_ts},
            headers=owner_headers,
        )
        assert r_past.status_code == 400

        # Exceeding MAX_API_KEYS_PER_USER returns 400
        cap_user_id, cap_jwt, _ = await _create_user_and_token(role='user', email_prefix='cap')
        for idx in range(MAX_API_KEYS_PER_USER):
            await Users.create_user_api_key(user_id=cap_user_id, key=create_api_key(), name=f'Key {idx}')

        r_over_cap = await client.post(
            '/api/v1/auths/api_keys',
            json={'name': 'One Too Many'},
            headers={'Authorization': f'Bearer {cap_jwt}'},
        )
        assert r_over_cap.status_code == 400
        assert 'limit' in r_over_cap.json()['detail'].lower()

    await asyncio.sleep(0)


# ---------------------------------------------------------------------------
# Positive & Boundary: Self-revocation when disabled + legacy /api_key compat
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_self_revocation_when_disabled_and_legacy_endpoint_compat(_db_lifecycle):
    app = _build_app()
    user_id, session_jwt, _ = await _create_user_and_token(role='user', email_prefix='compat')
    headers = {'Authorization': f'Bearer {session_jwt}'}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        # Create a key while enabled
        r_created = await client.post('/api/v1/auths/api_keys', json={'name': 'To Revoke'}, headers=headers)
        assert r_created.status_code == 201
        created_id = r_created.json()['id']

        # Disable auth.enable_api_keys: POST and GET are blocked (403), DELETE still succeeds
        await Config.upsert({'auth.enable_api_keys': False})
        try:
            r_post_disabled = await client.post('/api/v1/auths/api_keys', json={'name': 'Blocked'}, headers=headers)
            assert r_post_disabled.status_code == 403

            r_list_disabled = await client.get('/api/v1/auths/api_keys', headers=headers)
            assert r_list_disabled.status_code == 403

            r_del_disabled = await client.delete(f'/api/v1/auths/api_keys/{created_id}', headers=headers)
            assert r_del_disabled.status_code == 200
            assert r_del_disabled.json() is True
        finally:
            await Config.upsert({'auth.enable_api_keys': True})

        # Legacy POST/GET/DELETE /api/v1/auths/api_key remain compatible (with Cache-Control: no-store & hint on GET)
        r_legacy_post = await client.post('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_post.status_code == 200
        assert 'no-store' in r_legacy_post.headers.get('cache-control', '')
        assert r_legacy_post.headers.get('pragma') == 'no-cache'
        legacy_key = r_legacy_post.json()['api_key']
        assert re.fullmatch(r'sk-[0-9a-f]{64}', legacy_key) is not None

        r_legacy_get = await client.get('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_get.status_code == 200
        assert r_legacy_get.json()['api_key'] == f'sk-…{legacy_key[-4:]}'

        r_legacy_del = await client.delete('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_del.status_code == 200
        assert r_legacy_del.json() is True

        r_legacy_get_after = await client.get('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_get_after.status_code == 404

    await asyncio.sleep(0)


# ---------------------------------------------------------------------------
# Negative: GET /api_keys enforces features.api_keys permission
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_list_api_keys_requires_feature_permission(_db_lifecycle):
    app = _build_app()
    _, session_jwt, _ = await _create_user_and_token(role='user', email_prefix='perm-list')
    headers = {'Authorization': f'Bearer {session_jwt}'}

    original_perms = await Config.get('user.permissions')
    disabled_perms = {
        **(original_perms or {}),
        'features': {**((original_perms or {}).get('features') or {}), 'api_keys': False},
    }
    await Config.upsert({'user.permissions': disabled_perms})
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            r_list = await client.get('/api/v1/auths/api_keys', headers=headers)
            assert r_list.status_code == 403
    finally:
        await Config.upsert({'user.permissions': original_perms})

    await asyncio.sleep(0)


# ---------------------------------------------------------------------------
# Negative: Legacy /api_key security boundary (sk- key / non-human JWT / pending)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_legacy_endpoints_reject_sk_keys_non_human_jwts_and_pending_users(_db_lifecycle):
    app = _build_app()
    owner_id, owner_jwt, owner_stamp = await _create_user_and_token(role='user', email_prefix='legacy-sec-owner')
    _, pending_jwt, _ = await _create_user_and_token(role='pending', email_prefix='legacy-sec-pending')

    owner_headers = {'Authorization': f'Bearer {owner_jwt}'}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        # Seed an API key using the multi-key endpoint
        r_seed = await client.post('/api/v1/auths/api_keys', json={'name': 'Seed Key'}, headers=owner_headers)
        assert r_seed.status_code == 201
        seed_key = r_seed.json()['api_key']

        # 1. sk- API key bearer rejected with 403 on all 3 legacy /api_key endpoints
        sk_headers = {'Authorization': f'Bearer {seed_key}'}
        assert (await client.post('/api/v1/auths/api_key', headers=sk_headers)).status_code == 403
        assert (await client.get('/api/v1/auths/api_key', headers=sk_headers)).status_code == 403
        assert (await client.delete('/api/v1/auths/api_key', headers=sk_headers)).status_code == 403

        # 2. Synthetic automation/subagent JWTs rejected with 403 on all 3 legacy /api_key endpoints
        for typ in ('automation', 'subagent'):
            non_human_jwt = create_token({'id': owner_id, 'typ': typ, 'session_stamp': owner_stamp})
            nh_headers = {'Authorization': f'Bearer {non_human_jwt}'}
            assert (await client.post('/api/v1/auths/api_key', headers=nh_headers)).status_code == 403
            assert (await client.get('/api/v1/auths/api_key', headers=nh_headers)).status_code == 403
            assert (await client.delete('/api/v1/auths/api_key', headers=nh_headers)).status_code == 403

        # 3. Pending role human session rejected with 401 on all 3 legacy /api_key endpoints
        pending_headers = {'Authorization': f'Bearer {pending_jwt}'}
        assert (await client.post('/api/v1/auths/api_key', headers=pending_headers)).status_code == 401
        assert (await client.get('/api/v1/auths/api_key', headers=pending_headers)).status_code == 401
        assert (await client.delete('/api/v1/auths/api_key', headers=pending_headers)).status_code == 401

    await asyncio.sleep(0)


# ---------------------------------------------------------------------------
# Coexistence: Non-destructive legacy & multi-key coexistence
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_non_destructive_coexistence_legacy_and_named_keys(_db_lifecycle):
    app = _build_app()
    user_id, session_jwt, _ = await _create_user_and_token(role='user', email_prefix='coexist')
    headers = {'Authorization': f'Bearer {session_jwt}'}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        # Create 2 named keys via /api_keys
        r_named1 = await client.post('/api/v1/auths/api_keys', json={'name': 'Named Bot 1'}, headers=headers)
        assert r_named1.status_code == 201
        named1_id = r_named1.json()['id']

        r_named2 = await client.post('/api/v1/auths/api_keys', json={'name': 'Named Bot 2'}, headers=headers)
        assert r_named2.status_code == 201
        named2_id = r_named2.json()['id']

        # Boundary: DELETE /api_key returns False when only UUID keys exist and GET /api_key returns 404
        r_legacy_del_none = await client.delete('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_del_none.status_code == 200
        assert r_legacy_del_none.json() is False

        r_legacy_get_init = await client.get('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_get_init.status_code == 404

        # Generate legacy key via POST /api_key
        r_legacy_post1 = await client.post('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_post1.status_code == 200
        legacy_key1 = r_legacy_post1.json()['api_key']

        # GET /api_key returns the masked legacy key hint
        r_legacy_get1 = await client.get('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_get1.status_code == 200
        assert r_legacy_get1.json()['api_key'] == f'sk-…{legacy_key1[-4:]}'

        # GET /api_keys lists 3 keys total, including the 2 named keys intact
        r_list1 = await client.get('/api/v1/auths/api_keys', headers=headers)
        assert r_list1.status_code == 200
        listed1_ids = {k['id'] for k in r_list1.json()}
        assert named1_id in listed1_ids
        assert named2_id in listed1_ids
        assert f'key_{user_id}' in listed1_ids

        # Rotate legacy key by calling POST /api_key again
        r_legacy_post2 = await client.post('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_post2.status_code == 200
        legacy_key2 = r_legacy_post2.json()['api_key']
        assert legacy_key2 != legacy_key1

        # GET /api_key returns the new rotated legacy key hint
        r_legacy_get2 = await client.get('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_get2.status_code == 200
        assert r_legacy_get2.json()['api_key'] == f'sk-…{legacy_key2[-4:]}'

        # Named keys are still intact
        r_list2 = await client.get('/api/v1/auths/api_keys', headers=headers)
        assert r_list2.status_code == 200
        listed2_ids = {k['id'] for k in r_list2.json()}
        assert named1_id in listed2_ids
        assert named2_id in listed2_ids
        assert f'key_{user_id}' in listed2_ids

        # Delete legacy key via DELETE /api_key: revokes ONLY key_{user.id}
        r_legacy_del = await client.delete('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_del.status_code == 200
        assert r_legacy_del.json() is True

        # GET /api_key returns 404 (does NOT leak named keys)
        r_legacy_get_after = await client.get('/api/v1/auths/api_key', headers=headers)
        assert r_legacy_get_after.status_code == 404

        # GET /api_keys still lists both named keys intact!
        r_list3 = await client.get('/api/v1/auths/api_keys', headers=headers)
        assert r_list3.status_code == 200
        listed3_ids = [k['id'] for k in r_list3.json()]
        assert named1_id in listed3_ids
        assert named2_id in listed3_ids
        assert f'key_{user_id}' not in listed3_ids

        # Self-revocation when auth.enable_api_keys = False:
        r_create_again = await client.post('/api/v1/auths/api_key', headers=headers)
        assert r_create_again.status_code == 200

        await Config.upsert({'auth.enable_api_keys': False})
        try:
            assert (await client.post('/api/v1/auths/api_key', headers=headers)).status_code == 403
            r_del_disabled = await client.delete('/api/v1/auths/api_key', headers=headers)
            assert r_del_disabled.status_code == 200
            assert r_del_disabled.json() is True
        finally:
            await Config.upsert({'auth.enable_api_keys': True})

        assert (await client.get('/api/v1/auths/api_key', headers=headers)).status_code == 404
        r_list4 = await client.get('/api/v1/auths/api_keys', headers=headers)
        assert {k['id'] for k in r_list4.json()} == {named1_id, named2_id}

    await asyncio.sleep(0)


# ---------------------------------------------------------------------------
# Security: Step-up reauth, Cookie CSRF origin, Admin rotation/revocation parity
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_step_up_reauth_required_for_create_and_admin_delete(_db_lifecycle):
    app = _build_app()
    user_id, stale_user_jwt, _ = await _create_user_and_token(role='user', email_prefix='stale-u', auth_time=0)
    _, stale_admin_jwt, _ = await _create_user_and_token(role='admin', email_prefix='stale-a', auth_time=0)
    _, fresh_user_jwt, _ = await _create_user_and_token(role='user', email_prefix='fresh-u')
    _, fresh_admin_jwt, _ = await _create_user_and_token(role='admin', email_prefix='fresh-a')

    prev_reauth = await Config.get('auth.reauthentication.enable')
    await Config.upsert({'auth.reauthentication.enable': True})
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            # Stale user cannot POST /api/v1/auths/api_keys
            r_stale_create = await client.post(
                '/api/v1/auths/api_keys',
                json={'name': 'Should Fail'},
                headers={'Authorization': f'Bearer {stale_user_jwt}'},
            )
            assert r_stale_create.status_code == 403
            assert r_stale_create.json()['detail'] == 'reauthentication_required'

            # Stale admin cannot DELETE /api/v1/users/{user_id}/api_key
            r_stale_admin_del = await client.delete(
                f'/api/v1/users/{user_id}/api_key',
                headers={'Authorization': f'Bearer {stale_admin_jwt}'},
            )
            assert r_stale_admin_del.status_code == 403
            assert r_stale_admin_del.json()['detail'] == 'reauthentication_required'

            # Fresh bearer sessions without Origin header succeed (boundary check)
            r_fresh_create = await client.post(
                '/api/v1/auths/api_keys',
                json={'name': 'Fresh Key'},
                headers={'Authorization': f'Bearer {fresh_user_jwt}'},
            )
            assert r_fresh_create.status_code == 201

            r_fresh_admin_del = await client.delete(
                f'/api/v1/users/{user_id}/api_key',
                headers={'Authorization': f'Bearer {fresh_admin_jwt}'},
            )
            assert r_fresh_admin_del.status_code == 200
            assert r_fresh_admin_del.json() is True
    finally:
        await Config.upsert({'auth.reauthentication.enable': prev_reauth})

    await asyncio.sleep(0)


@pytest.mark.asyncio(loop_scope='module')
async def test_cookie_csrf_same_origin_guard_all_six_mutation_routes(_db_lifecycle):
    app = _build_app()
    user_id, user_jwt, _ = await _create_user_and_token(role='user', email_prefix='csrf-user')
    _, admin_jwt, _ = await _create_user_and_token(role='admin', email_prefix='csrf-admin')

    # Seed a key for DELETE /api_keys/{key_id}
    seed = await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='CSRF Seed')

    cross_origin = {'Origin': 'https://evil.example', 'Sec-Fetch-Site': 'cross-site'}
    same_origin = {'Sec-Fetch-Site': 'same-origin'}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        # Cross-origin cookie requests rejected with 403 on all 6 mutation routes
        r1 = await client.post('/api/v1/auths/api_key', cookies={'token': user_jwt}, headers=cross_origin)
        assert r1.status_code == 403 and r1.json()['detail'] == 'Invalid request origin.'

        r2 = await client.delete('/api/v1/auths/api_key', cookies={'token': user_jwt}, headers=cross_origin)
        assert r2.status_code == 403 and r2.json()['detail'] == 'Invalid request origin.'

        r3 = await client.post(
            '/api/v1/auths/api_keys',
            json={'name': 'Evil'},
            cookies={'token': user_jwt},
            headers=cross_origin,
        )
        assert r3.status_code == 403 and r3.json()['detail'] == 'Invalid request origin.'

        r4 = await client.delete(
            f'/api/v1/auths/api_keys/{seed.id}',
            cookies={'token': user_jwt},
            headers=cross_origin,
        )
        assert r4.status_code == 403 and r4.json()['detail'] == 'Invalid request origin.'

        r5 = await client.post(
            f'/api/v1/users/{user_id}/api_key/rotate',
            cookies={'token': admin_jwt},
            headers=cross_origin,
        )
        assert r5.status_code == 403 and r5.json()['detail'] == 'Invalid request origin.'

        r6 = await client.delete(
            f'/api/v1/users/{user_id}/api_key',
            cookies={'token': admin_jwt},
            headers=cross_origin,
        )
        assert r6.status_code == 403 and r6.json()['detail'] == 'Invalid request origin.'

        # Same-origin cookie requests succeed on all 6 mutation routes
        ok1 = await client.post('/api/v1/auths/api_key', cookies={'token': user_jwt}, headers=same_origin)
        assert ok1.status_code == 200
        assert 'no-store' in ok1.headers.get('cache-control', '')

        ok2 = await client.delete('/api/v1/auths/api_key', cookies={'token': user_jwt}, headers=same_origin)
        assert ok2.status_code == 200 and ok2.json() is True

        ok3 = await client.post(
            '/api/v1/auths/api_keys',
            json={'name': 'Good'},
            cookies={'token': user_jwt},
            headers=same_origin,
        )
        assert ok3.status_code == 201
        created_id = ok3.json()['id']

        ok4 = await client.delete(
            f'/api/v1/auths/api_keys/{created_id}',
            cookies={'token': user_jwt},
            headers=same_origin,
        )
        assert ok4.status_code == 200 and ok4.json() is True

        ok5 = await client.post(
            f'/api/v1/users/{user_id}/api_key/rotate',
            cookies={'token': admin_jwt},
            headers=same_origin,
        )
        assert ok5.status_code == 200
        assert 'no-store' in ok5.headers.get('cache-control', '')

        ok6 = await client.delete(
            f'/api/v1/users/{user_id}/api_key',
            cookies={'token': admin_jwt},
            headers=same_origin,
        )
        assert ok6.status_code == 200 and ok6.json() is True

    await asyncio.sleep(0)


@pytest.mark.asyncio(loop_scope='module')
async def test_admin_rotate_revokes_all_named_keys_and_blocks_pending_and_non_human(_db_lifecycle):
    app = _build_app()
    admin_id, admin_jwt, admin_stamp = await _create_user_and_token(role='admin', email_prefix='adm-rot')
    target_id, _, _ = await _create_user_and_token(role='user', email_prefix='adm-tgt')
    pending_id, _, _ = await _create_user_and_token(role='pending', email_prefix='adm-pnd')

    admin_headers = {'Authorization': f'Bearer {admin_jwt}'}

    # Seed two UUID named keys on target
    k1 = await Users.create_user_api_key(user_id=target_id, key=create_api_key(), name='UUID Key 1')
    k2 = await Users.create_user_api_key(user_id=target_id, key=create_api_key(), name='UUID Key 2')

    # Seed an admin API key to verify non-human rejection on DELETE /users/{id}/api_key
    admin_key = await Users.create_user_api_key(user_id=admin_id, key=create_api_key(), name='Admin SK')

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        # Non-human admin tokens (sk- and automation JWT) rejected on DELETE /users/{id}/api_key
        assert (
            await client.delete(
                f'/api/v1/users/{target_id}/api_key',
                headers={'Authorization': f'Bearer {admin_key.api_key}'},
            )
        ).status_code == 403

        automation_jwt = create_token({'id': admin_id, 'typ': 'automation', 'session_stamp': admin_stamp})
        assert (
            await client.delete(
                f'/api/v1/users/{target_id}/api_key',
                headers={'Authorization': f'Bearer {automation_jwt}'},
            )
        ).status_code == 403

        # Admin cannot rotate key for pending user (403)
        r_pending_rot = await client.post(f'/api/v1/users/{pending_id}/api_key/rotate', headers=admin_headers)
        assert r_pending_rot.status_code == 403

        # Admin rotate revokes ALL prior UUID named keys and replaces key_{target_id}
        r_rot = await client.post(f'/api/v1/users/{target_id}/api_key/rotate', headers=admin_headers)
        assert r_rot.status_code == 200
        assert 'no-store' in r_rot.headers.get('cache-control', '')
        rotated_key = r_rot.json()['api_key']
        assert re.fullmatch(r'sk-[0-9a-f]{64}', rotated_key) is not None

        remaining = await Users.get_user_api_keys_by_user_id(target_id)
        remaining_ids = {entry.id for entry in remaining}
        assert k1.id not in remaining_ids
        assert k2.id not in remaining_ids
        assert remaining_ids == {f'key_{target_id}'}

    await asyncio.sleep(0)


@pytest.mark.asyncio(loop_scope='module')
async def test_sqlalchemy_error_returns_409_conflict(_db_lifecycle, monkeypatch):
    app = _build_app()
    _, user_jwt, _ = await _create_user_and_token(role='user', email_prefix='sqla-u')
    target_id, _, _ = await _create_user_and_token(role='user', email_prefix='sqla-tgt')
    _, admin_jwt, _ = await _create_user_and_token(role='admin', email_prefix='sqla-a')

    async def _raise_sqla(*args, **kwargs):
        raise SQLAlchemyError('simulated lock conflict')

    monkeypatch.setattr(Users, 'update_user_api_key_by_id', _raise_sqla)
    monkeypatch.setattr(Users, 'create_user_api_key', _raise_sqla)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        r_legacy = await client.post('/api/v1/auths/api_key', headers={'Authorization': f'Bearer {user_jwt}'})
        assert r_legacy.status_code == 409

        r_named = await client.post(
            '/api/v1/auths/api_keys',
            json={'name': 'Conflict'},
            headers={'Authorization': f'Bearer {user_jwt}'},
        )
        assert r_named.status_code == 409

        r_rotate = await client.post(
            f'/api/v1/users/{target_id}/api_key/rotate',
            headers={'Authorization': f'Bearer {admin_jwt}'},
        )
        assert r_rotate.status_code == 409

    await asyncio.sleep(0)


# ---------------------------------------------------------------------------
# Security & Transports: sk- transport, pending check, state flag & quota
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_sk_auth_transport_pending_state_flag_and_quota(_db_lifecycle):
    app = _build_app()
    user_id, session_jwt, _ = await _create_user_and_token(role='user', email_prefix='transport')
    headers = {'Authorization': f'Bearer {session_jwt}'}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        # Create an API key
        r_create = await client.post('/api/v1/auths/api_keys', json={'name': 'Auth Test Key'}, headers=headers)
        assert r_create.status_code == 201
        api_key = r_create.json()['api_key']

        # 1. Authorization: Bearer sk-... succeeds
        r_bearer = await client.get('/test/current-user', headers={'Authorization': f'Bearer {api_key}'})
        assert r_bearer.status_code == 200
        assert r_bearer.json()['id'] == user_id

        r_bearer_opt = await client.get('/test/optional-user', headers={'Authorization': f'Bearer {api_key}'})
        assert r_bearer_opt.status_code == 200
        assert r_bearer_opt.json()['user_id'] == user_id

        # 2. x-api-key: sk-... succeeds
        r_x_api = await client.get('/test/current-user', headers={CUSTOM_API_KEY_HEADER: api_key})
        assert r_x_api.status_code == 200
        assert r_x_api.json()['id'] == user_id

        r_x_api_opt = await client.get('/test/optional-user', headers={CUSTOM_API_KEY_HEADER: api_key})
        assert r_x_api_opt.status_code == 200
        assert r_x_api_opt.json()['user_id'] == user_id

        # 3. Cookie sk- rejected with 401 on get_current_user, and returns None on optional
        r_cookie = await client.get('/test/current-user', cookies={'token': api_key})
        assert r_cookie.status_code == 401
        assert r_cookie.json()['detail'] == ERROR_MESSAGES.INVALID_TOKEN

        r_cookie_opt = await client.get('/test/optional-user', cookies={'token': api_key})
        assert r_cookie_opt.status_code == 200
        assert r_cookie_opt.json()['user_id'] is None

        # 4. Cookie sk- with middleware copying cookie to request.state.token is STILL rejected
        r_cookie_sim = await client.get(
            '/test/current-user',
            cookies={'token': api_key},
            headers={'x-simulate-cookie-copy-middleware': 'true'},
        )
        assert r_cookie_sim.status_code == 401
        assert r_cookie_sim.json()['detail'] == ERROR_MESSAGES.INVALID_TOKEN

        r_cookie_sim_opt = await client.get(
            '/test/optional-user',
            cookies={'token': api_key},
            headers={'x-simulate-cookie-copy-middleware': 'true'},
        )
        assert r_cookie_sim_opt.status_code == 200
        assert r_cookie_sim_opt.json()['user_id'] is None

        # 5. request.state.enable_api_keys = False rejected with 403
        r_state_disabled = await client.get(
            '/test/current-user',
            headers={'Authorization': f'Bearer {api_key}', 'x-disable-api-keys-state': 'true'},
        )
        assert r_state_disabled.status_code == 403
        assert r_state_disabled.json()['detail'] == ERROR_MESSAGES.API_KEY_NOT_ALLOWED

        r_state_create_disabled = await client.post(
            '/api/v1/auths/api_key',
            headers={**headers, 'x-disable-api-keys-state': 'true'},
        )
        assert r_state_create_disabled.status_code == 403
        assert r_state_create_disabled.json()['detail'] == ERROR_MESSAGES.API_KEY_CREATION_NOT_ALLOWED

        # 6. pending user rejected on sk- auth (401)
        await Users.update_user_role_by_id(user_id, 'pending')
        try:
            r_pending_sk = await client.get('/test/current-user', headers={'Authorization': f'Bearer {api_key}'})
            assert r_pending_sk.status_code == 401
            assert r_pending_sk.json()['detail'] == ERROR_MESSAGES.INVALID_TOKEN

            r_pending_opt = await client.get('/test/optional-user', headers={'Authorization': f'Bearer {api_key}'})
            assert r_pending_opt.status_code == 200
            assert r_pending_opt.json()['user_id'] is None
        finally:
            await Users.update_user_role_by_id(user_id, 'user')

        # 7. Legacy POST /api_key enforces MAX_API_KEYS_PER_USER
        quota_user_id, quota_jwt, _ = await _create_user_and_token(role='user', email_prefix='legacy-quota')
        quota_headers = {'Authorization': f'Bearer {quota_jwt}'}

        for idx in range(MAX_API_KEYS_PER_USER):
            await Users.create_user_api_key(
                user_id=quota_user_id,
                key=create_api_key(),
                name=f'Quota Key {idx}',
            )

        r_over_quota = await client.post('/api/v1/auths/api_key', headers=quota_headers)
        assert r_over_quota.status_code == 400
        assert r_over_quota.json()['detail'] == 'API key limit reached'

        user_keys = await Users.get_user_api_keys_by_user_id(quota_user_id)
        assert len(user_keys) == MAX_API_KEYS_PER_USER
        await Users.delete_user_api_key_by_key_id(user_keys[0].id, quota_user_id)

        r_legacy_create = await client.post('/api/v1/auths/api_key', headers=quota_headers)
        assert r_legacy_create.status_code == 200

        r_legacy_rotate = await client.post('/api/v1/auths/api_key', headers=quota_headers)
        assert r_legacy_rotate.status_code == 200

    await asyncio.sleep(0)
