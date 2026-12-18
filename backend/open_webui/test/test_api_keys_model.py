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
import uuid

_BACKEND_DIR = str(Path(__file__).resolve().parents[2])
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

_TEST_DATA_DIR = tempfile.mkdtemp(prefix='owui-api-keys-test-')
atexit.register(shutil.rmtree, _TEST_DATA_DIR, True)

os.environ.setdefault('WEBUI_SECRET_KEY', 'test-secret-key-for-api-key-unit-tests')
os.environ.setdefault('DATA_DIR', _TEST_DATA_DIR)
os.environ.setdefault('VECTOR_DB', 'none')
os.environ.setdefault('ENABLE_API_KEYS', 'true')
os.environ.setdefault('USER_PERMISSIONS_FEATURES_API_KEYS', 'true')

from fastapi import Depends, FastAPI
import httpx
from pydantic import ValidationError
import pytest
import pytest_asyncio
from sqlalchemy import select, update

from open_webui.constants import ERROR_MESSAGES
from open_webui.internal.db import async_engine, get_async_db
from open_webui.models.auths import Auth, Auths
from open_webui.models.users import (
    MAX_API_KEYS_PER_USER,
    ApiKey,
    ApiKeyCreateForm,
    ApiKeyCreatedResponse,
    ApiKeyResponse,
    User,
    Users,
    _api_key_response_kwargs,
    format_api_key_prefix,
)
from open_webui.utils.auth import create_api_key, create_token, get_verified_human_user


@pytest_asyncio.fixture(scope='module', loop_scope='module')
async def _db_lifecycle():
    yield
    await asyncio.sleep(0)
    await async_engine.dispose()


async def _create_test_user(role: str = 'user', email_prefix: str = 'user') -> tuple[str, int]:
    uid = str(uuid.uuid4())
    email = f'{email_prefix}-{uid}@example.com'
    user = await Auths.insert_new_auth(
        email=email,
        password='hashed-password-placeholder',
        name=f'Test {role}',
        role=role,
    )
    assert user is not None
    async with get_async_db() as session:
        auth = await session.get(Auth, user.id)
        assert auth is not None
        return user.id, auth.session_stamp


# ---------------------------------------------------------------------------
# Positive: Multi-key CRUD, duplicate names, masking, legacy data, ordering
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_multi_key_creation_duplicate_names_masking_and_ordering(_db_lifecycle):
    user_id, _ = await _create_test_user(role='user', email_prefix='multi')

    key_1 = create_api_key()
    key_2 = create_api_key()
    key_3 = create_api_key()

    created_1 = await Users.create_user_api_key(user_id=user_id, key=key_1, name='Personal Bot')
    created_2 = await Users.create_user_api_key(user_id=user_id, key=key_2, name='Personal Bot')
    created_3 = await Users.create_user_api_key(user_id=user_id, key=key_3, name='CI Runner')

    assert isinstance(created_1, ApiKeyCreatedResponse)
    assert created_1.api_key == key_1
    assert created_1.key_prefix == f'sk-...{key_1[-4:]}'
    assert created_1.name == 'Personal Bot'
    assert created_2.name == 'Personal Bot'
    assert created_1.id != created_2.id

    # Insert a legacy row with data=None and stagger created_at timestamps to verify DESC order
    legacy_key = create_api_key()
    legacy_id = f'key_{user_id}'
    base_ts = int(time.time()) - 1000
    async with get_async_db() as session:
        await session.execute(
            update(ApiKey).where(ApiKey.id == created_1.id).values(created_at=base_ts + 10, updated_at=base_ts + 10)
        )
        await session.execute(
            update(ApiKey).where(ApiKey.id == created_2.id).values(created_at=base_ts + 20, updated_at=base_ts + 20)
        )
        await session.execute(
            update(ApiKey).where(ApiKey.id == created_3.id).values(created_at=base_ts + 30, updated_at=base_ts + 30)
        )
        session.add(
            ApiKey(
                id=legacy_id,
                user_id=user_id,
                key=legacy_key,
                data=None,
                created_at=base_ts,
                updated_at=base_ts,
            )
        )
        await session.commit()

    listed = await Users.get_user_api_keys_by_user_id(user_id)
    assert len(listed) == 4
    assert [item.id for item in listed] == [created_3.id, created_2.id, created_1.id, legacy_id]

    for item in listed:
        assert isinstance(item, ApiKeyResponse)
        dumped = item.model_dump()
        assert 'key' not in dumped
        assert 'api_key' not in dumped
        assert item.key_prefix.startswith('sk-...')

    assert listed[0].key_prefix == f'sk-...{key_3[-4:]}'
    assert listed[1].name == 'Personal Bot'
    assert listed[2].name == 'Personal Bot'
    assert listed[3].name == 'Default'
    assert listed[3].key_prefix == f'sk-...{legacy_key[-4:]}'


def test_format_api_key_prefix_and_create_form_validation():
    assert format_api_key_prefix('sk-abcdef1234') == 'sk-...1234'
    assert format_api_key_prefix('sk-1234') == 'sk-...1234'
    assert format_api_key_prefix('sk-123') == 'sk-...****'
    assert format_api_key_prefix('') == 'sk-...****'

    form = ApiKeyCreateForm(name='  Automation Key  ', expires_at=1234567890)
    assert form.name == 'Automation Key'
    assert form.expires_at == 1234567890

    max_len_form = ApiKeyCreateForm(name='x' * 100)
    assert len(max_len_form.name) == 100

    for bad_name in ['', '   ', 'x' * 101, 'bad\x00key', 'bad\nkey', 'bad\x1fkey', 'bad\x7fkey']:
        with pytest.raises(ValidationError):
            ApiKeyCreateForm(name=bad_name)

    # Expiry timestamp validation:
    # Allows None, 0, negative (past timestamp handled by router), and max timestamp <= 253402300799
    assert ApiKeyCreateForm(name='Valid', expires_at=None).expires_at is None
    assert ApiKeyCreateForm(name='Valid', expires_at=0).expires_at == 0
    assert ApiKeyCreateForm(name='Valid', expires_at=-100).expires_at == -100
    assert ApiKeyCreateForm(name='Valid', expires_at=253402300799).expires_at == 253402300799

    for overflow_ts in [253402300800, 9999999999999999999999999]:
        with pytest.raises(ValidationError, match='exceeds maximum supported date'):
            ApiKeyCreateForm(name='Overflow', expires_at=overflow_ts)

    # Response kwargs name coercion:
    now_ts = int(time.time())
    dummy_key = ApiKey(
        id='test-id',
        user_id='test-user',
        key='sk-1234567890abcdef',
        data={'name': None},
        expires_at=None,
        last_used_at=None,
        created_at=now_ts,
        updated_at=now_ts,
    )
    assert _api_key_response_kwargs(dummy_key, now_ts)['name'] == 'Default'

    dummy_key.data = {'name': ''}
    assert _api_key_response_kwargs(dummy_key, now_ts)['name'] == 'Default'

    dummy_key.data = {}
    assert _api_key_response_kwargs(dummy_key, now_ts)['name'] == 'Default'

    dummy_key.data = None
    assert _api_key_response_kwargs(dummy_key, now_ts)['name'] == 'Default'

    dummy_key.data = {'name': 12345}
    assert _api_key_response_kwargs(dummy_key, now_ts)['name'] == '12345'

    dummy_key.data = {'name': 'Custom Named Key'}
    assert _api_key_response_kwargs(dummy_key, now_ts)['name'] == 'Custom Named Key'


# ---------------------------------------------------------------------------
# Positive & Boundary: Expiration enforcement and throttled last_used_at
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_api_key_expiration_and_throttled_last_used_at(_db_lifecycle):
    user_id, _ = await _create_test_user(role='user', email_prefix='expiry')
    now = int(time.time())

    key_never = create_api_key()
    key_future = create_api_key()
    key_expired_past = create_api_key()
    key_expired_now = create_api_key()

    never_rec = await Users.create_user_api_key(user_id=user_id, key=key_never, name='No Expiry', expires_at=None)
    future_rec = await Users.create_user_api_key(user_id=user_id, key=key_future, name='Future', expires_at=now + 3600)
    await Users.create_user_api_key(user_id=user_id, key=key_expired_past, name='Past', expires_at=now - 10)
    await Users.create_user_api_key(user_id=user_id, key=key_expired_now, name='Boundary', expires_at=now)

    # Unexpired and non-expiring keys resolve and set last_used_at
    resolved_never = await Users.get_user_by_api_key(key_never)
    resolved_future = await Users.get_user_by_api_key(key_future)
    assert resolved_never is not None and resolved_never.id == user_id
    assert resolved_future is not None and resolved_future.id == user_id

    # Expired keys (<= now) return None
    assert await Users.get_user_by_api_key(key_expired_past) is None
    assert await Users.get_user_by_api_key(key_expired_now) is None

    async with get_async_db() as session:
        row_never = await session.get(ApiKey, never_rec.id)
        row_future = await session.get(ApiKey, future_rec.id)
        assert row_never is not None and row_never.last_used_at is not None
        assert row_future is not None and row_future.last_used_at is not None

        # Within 60s window: set last_used_at = now - 30 -> should NOT update on next lookup
        pinned_recent = int(time.time()) - 30
        await session.execute(update(ApiKey).where(ApiKey.id == never_rec.id).values(last_used_at=pinned_recent))
        await session.commit()

    assert await Users.get_user_by_api_key(key_never) is not None
    async with get_async_db() as session:
        row_never = await session.get(ApiKey, never_rec.id)
        assert row_never is not None
        assert row_never.last_used_at == pinned_recent

        # At/beyond 60s window: set last_used_at = now - 60 -> SHOULD update on next lookup
        stale_ts = int(time.time()) - 60
        await session.execute(update(ApiKey).where(ApiKey.id == never_rec.id).values(last_used_at=stale_ts))
        await session.commit()

    assert await Users.get_user_by_api_key(key_never) is not None
    async with get_async_db() as session:
        row_never = await session.get(ApiKey, never_rec.id)
        assert row_never is not None
        assert row_never.last_used_at >= stale_ts + 60


# ---------------------------------------------------------------------------
# Negative: CSPRNG entropy, get_verified_human_user, IDOR, quota, user delete
# ---------------------------------------------------------------------------


def test_create_api_key_uses_256_bit_csprng_hex():
    key_1 = create_api_key()
    key_2 = create_api_key()
    assert re.fullmatch(r'sk-[0-9a-f]{64}', key_1) is not None
    assert re.fullmatch(r'sk-[0-9a-f]{64}', key_2) is not None
    assert key_1 != key_2


@pytest.mark.asyncio(loop_scope='module')
async def test_get_verified_human_user_enforces_human_session_and_verified_role(_db_lifecycle):
    app = FastAPI()

    @app.get('/human-verified')
    async def _protected(user=Depends(get_verified_human_user)):
        return {'id': user.id, 'role': user.role}

    user_id, user_stamp = await _create_test_user(role='user', email_prefix='verified')
    admin_id, admin_stamp = await _create_test_user(role='admin', email_prefix='admin')
    pending_id, pending_stamp = await _create_test_user(role='pending', email_prefix='pending')

    api_key = create_api_key()
    await Users.create_user_api_key(user_id=user_id, key=api_key, name='Bearer Key')

    user_session_jwt = create_token({'id': user_id, 'typ': 'session', 'session_stamp': user_stamp})
    admin_session_jwt = create_token({'id': admin_id, 'typ': 'session', 'session_stamp': admin_stamp})
    pending_session_jwt = create_token({'id': pending_id, 'typ': 'session', 'session_stamp': pending_stamp})
    automation_jwt = create_token({'id': user_id, 'typ': 'automation', 'session_stamp': user_stamp})
    subagent_jwt = create_token({'id': user_id, 'typ': 'subagent', 'session_stamp': user_stamp})

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        # Verified human sessions succeed
        r_user = await client.get('/human-verified', headers={'Authorization': f'Bearer {user_session_jwt}'})
        assert r_user.status_code == 200
        assert r_user.json() == {'id': user_id, 'role': 'user'}

        r_admin = await client.get('/human-verified', headers={'Authorization': f'Bearer {admin_session_jwt}'})
        assert r_admin.status_code == 200
        assert r_admin.json() == {'id': admin_id, 'role': 'admin'}

        # API key auth rejected by get_human_user (403)
        r_api_key = await client.get('/human-verified', headers={'Authorization': f'Bearer {api_key}'})
        assert r_api_key.status_code == 403
        assert r_api_key.json()['detail'] == 'A human session is required.'

        # Non-human JWTs rejected by get_human_user (403)
        for token in (automation_jwt, subagent_jwt):
            r_non_human = await client.get('/human-verified', headers={'Authorization': f'Bearer {token}'})
            assert r_non_human.status_code == 403
            assert r_non_human.json()['detail'] == 'A human session is required.'

        # Pending account rejected by get_verified_human_user (401)
        r_pending = await client.get('/human-verified', headers={'Authorization': f'Bearer {pending_session_jwt}'})
        assert r_pending.status_code == 401
        assert r_pending.json()['detail'] == ERROR_MESSAGES.ACCESS_PROHIBITED

        # Unauthenticated rejected (401)
        r_anon = await client.get('/human-verified')
        assert r_anon.status_code == 401

    await asyncio.sleep(0)


@pytest.mark.asyncio(loop_scope='module')
async def test_idor_delete_max_keys_cap_and_delete_user_cleanup(_db_lifecycle):
    assert MAX_API_KEYS_PER_USER == 50

    owner_id, _ = await _create_test_user(role='user', email_prefix='owner')
    other_id, _ = await _create_test_user(role='user', email_prefix='other')

    owner_k1 = await Users.create_user_api_key(user_id=owner_id, key=create_api_key(), name='K1', max_keys=2)
    owner_k2 = await Users.create_user_api_key(user_id=owner_id, key=create_api_key(), name='K2', max_keys=2)

    # Cap enforced at >= max_keys
    with pytest.raises(ValueError, match='API key limit reached'):
        await Users.create_user_api_key(user_id=owner_id, key=create_api_key(), name='K3', max_keys=2)

    # IDOR: another user cannot delete owner's key
    assert await Users.delete_user_api_key_by_key_id(owner_k1.id, other_id) is False
    assert len(await Users.get_user_api_keys_by_user_id(owner_id)) == 2

    # Owner can delete their own specific key without removing sibling keys
    assert await Users.delete_user_api_key_by_key_id(owner_k1.id, owner_id) is True
    remaining = await Users.get_user_api_keys_by_user_id(owner_id)
    assert [k.id for k in remaining] == [owner_k2.id]

    # Deleting already-deleted key returns False
    assert await Users.delete_user_api_key_by_key_id(owner_k1.id, owner_id) is False

    # Backwards compatibility for legacy single-key helpers
    legacy_raw = create_api_key()
    assert await Users.update_user_api_key_by_id(other_id, legacy_raw) is True
    assert await Users.get_user_api_key_by_id(other_id) == legacy_raw
    assert await Users.delete_user_api_key_by_id(other_id) is True
    assert await Users.get_user_api_key_by_id(other_id) is None

    # delete_user_by_id removes all ApiKey rows for that user on SQLite (no orphan rows)
    await Users.create_user_api_key(user_id=owner_id, key=create_api_key(), name='K3')
    assert len(await Users.get_user_api_keys_by_user_id(owner_id)) == 2

    assert await Users.delete_user_by_id(owner_id) is True
    async with get_async_db() as session:
        leftover = (await session.execute(select(ApiKey).where(ApiKey.user_id == owner_id))).scalars().all()
        assert leftover == []


# ---------------------------------------------------------------------------
# Positive & Security: Regression tests for OI-7 hardening
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_update_user_api_key_preserves_named_keys(_db_lifecycle):
    """Verify update_user_api_key_by_id narrows deletion strictly to key_{id} and leaves named UUID keys untouched."""
    user_id, _ = await _create_test_user(role='user', email_prefix='legacy-update')

    k_named_1 = await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Named Key 1')
    k_named_2 = await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Named Key 2')

    legacy_key_1 = create_api_key()
    assert await Users.update_user_api_key_by_id(user_id, legacy_key_1) is True

    # Named keys must still exist
    listed = await Users.get_user_api_keys_by_user_id(user_id)
    listed_ids = {k.id for k in listed}
    assert k_named_1.id in listed_ids
    assert k_named_2.id in listed_ids
    assert f'key_{user_id}' in listed_ids

    # Check that key_{id} has data={'name': 'Default'}
    async with get_async_db() as session:
        legacy_row = await session.get(ApiKey, f'key_{user_id}')
        assert legacy_row is not None
        assert legacy_row.key == legacy_key_1
        assert legacy_row.data == {'name': 'Default'}

    # Updating legacy key again replaces only key_{id}
    legacy_key_2 = create_api_key()
    assert await Users.update_user_api_key_by_id(user_id, legacy_key_2) is True

    listed_after = await Users.get_user_api_keys_by_user_id(user_id)
    listed_after_ids = {k.id for k in listed_after}
    assert k_named_1.id in listed_after_ids
    assert k_named_2.id in listed_after_ids
    assert f'key_{user_id}' in listed_after_ids
    assert len(listed_after) == 3

    async with get_async_db() as session:
        legacy_row_after = await session.get(ApiKey, f'key_{user_id}')
        assert legacy_row_after is not None
        assert legacy_row_after.key == legacy_key_2


@pytest.mark.asyncio(loop_scope='module')
async def test_get_user_api_key_by_id_show_once_isolation_and_number_ordering(_db_lifecycle):
    """Verify get_user_api_key_by_id never leaks show-once named keys on number=None, filters expired, and orders by number."""
    user_id, _ = await _create_test_user(role='user', email_prefix='get-key-iso')
    now = int(time.time())

    # When user has only named UUID keys (no legacy key):
    named_raw_1 = create_api_key()
    await Users.create_user_api_key(user_id=user_id, key=named_raw_1, name='Show-Once Named')

    # Default lookup (number=None) strictly queries key_{id} and must NOT leak named key
    assert await Users.get_user_api_key_by_id(user_id) is None
    assert await Users.get_user_api_key_by_id(user_id, number=None) is None

    # Set up legacy key
    legacy_raw = create_api_key()
    await Users.update_user_api_key_by_id(user_id, legacy_raw)
    assert await Users.get_user_api_key_by_id(user_id) == legacy_raw

    # When legacy key is expired:
    async with get_async_db() as session:
        await session.execute(update(ApiKey).where(ApiKey.id == f'key_{user_id}').values(expires_at=now - 50))
        await session.commit()

    # Expired legacy key must return None
    assert await Users.get_user_api_key_by_id(user_id) is None

    # Reset legacy key to unexpired
    async with get_async_db() as session:
        await session.execute(
            update(ApiKey).where(ApiKey.id == f'key_{user_id}').values(expires_at=None, created_at=now - 1000)
        )
        await session.commit()
    assert await Users.get_user_api_key_by_id(user_id) == legacy_raw

    # Create additional named keys with controlled timestamps
    named_raw_2 = create_api_key()
    named_created_2 = await Users.create_user_api_key(user_id=user_id, key=named_raw_2, name='Named 2')

    named_raw_expired = create_api_key()
    await Users.create_user_api_key(user_id=user_id, key=named_raw_expired, name='Expired Named', expires_at=now - 100)

    async with get_async_db() as session:
        await session.execute(update(ApiKey).where(ApiKey.id == named_created_2.id).values(created_at=now - 500))
        await session.commit()

    # Test number parameter:
    # Negative number returns None
    assert await Users.get_user_api_key_by_id(user_id, number=-1) is None
    assert await Users.get_user_api_key_by_id(user_id, number=-99) is None

    # number=0: legacy key comes first due to case((ApiKey.id == f'key_{id}', 0), else_=1)
    assert await Users.get_user_api_key_by_id(user_id, number=0) == legacy_raw

    # number=1 and number=2: return unexpired named keys ordered by created_at DESC
    # Expired key (named_raw_expired) is filtered out
    unexpired_1 = await Users.get_user_api_key_by_id(user_id, number=1)
    unexpired_2 = await Users.get_user_api_key_by_id(user_id, number=2)
    assert {unexpired_1, unexpired_2} == {named_raw_1, named_raw_2}

    # Out of bounds number returns None
    assert await Users.get_user_api_key_by_id(user_id, number=3) is None
    assert await Users.get_user_api_key_by_id(user_id, number=10) is None


@pytest.mark.asyncio(loop_scope='module')
async def test_get_user_by_api_key_security_active_auth_and_oversized(_db_lifecycle):
    """Verify get_user_by_api_key enforces length limits, unexpired keys, and joins Auth.active."""
    user_id, _ = await _create_test_user(role='user', email_prefix='auth-active')

    # Empty string or oversized string (> 256 chars) returns None immediately
    assert await Users.get_user_by_api_key('') is None
    assert await Users.get_user_by_api_key('x' * 257) is None

    key = create_api_key()
    await Users.create_user_api_key(user_id=user_id, key=key, name='Active Key')

    # Active user resolves correctly
    resolved = await Users.get_user_by_api_key(key)
    assert resolved is not None
    assert resolved.id == user_id

    # Deactivated user (Auth.active = False) cannot authenticate via API key
    async with get_async_db() as session:
        await session.execute(update(Auth).where(Auth.id == user_id).values(active=False))
        await session.commit()

    assert await Users.get_user_by_api_key(key) is None

    # Reactivated user can authenticate again
    async with get_async_db() as session:
        await session.execute(update(Auth).where(Auth.id == user_id).values(active=True))
        await session.commit()

    assert await Users.get_user_by_api_key(key) is not None

    # User with no Auth record cannot authenticate
    orphan_user_id = str(uuid.uuid4())
    async with get_async_db() as session:
        session.add(
            User(
                id=orphan_user_id,
                name='Orphan User',
                email='orphan@example.com',
                role='user',
                created_at=int(time.time()),
                updated_at=int(time.time()),
            )
        )
        await session.commit()

    orphan_key = create_api_key()
    await Users.create_user_api_key(user_id=orphan_user_id, key=orphan_key, name='Orphan Key')
    assert await Users.get_user_by_api_key(orphan_key) is None


@pytest.mark.asyncio(loop_scope='module')
async def test_get_user_by_api_key_handles_last_used_at_exception(_db_lifecycle, monkeypatch):
    """Verify get_user_by_api_key materializes user before last_used_at and handles commit failure gracefully."""
    user_id, _ = await _create_test_user(role='user', email_prefix='commit-fail')
    key = create_api_key()
    await Users.create_user_api_key(user_id=user_id, key=key, name='Graceful Fail Key')

    # Force last_used_at update attempt by setting last_used_at to stale
    stale_ts = int(time.time()) - 200
    async with get_async_db() as session:
        await session.execute(update(ApiKey).where(ApiKey.key == key).values(last_used_at=stale_ts))
        await session.commit()

    from sqlalchemy.ext.asyncio import AsyncSession

    async def mock_commit(self):
        raise RuntimeError('Simulated database error during last_used_at commit')

    monkeypatch.setattr(AsyncSession, 'commit', mock_commit)

    # Must not raise an exception, must return user_model
    resolved = await Users.get_user_by_api_key(key)
    assert resolved is not None
    assert resolved.id == user_id


@pytest.mark.asyncio(loop_scope='module')
async def test_create_user_api_key_post_flush_toctou_rollback(_db_lifecycle):
    """Verify create_user_api_key flushes and checks count > max_keys, rolling back on race condition."""
    user_id, _ = await _create_test_user(role='user', email_prefix='toctou')

    # Create 1 key with max_keys=1
    k1 = await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='First', max_keys=1)
    assert k1 is not None

    # Second key with max_keys=1 should fail
    with pytest.raises(ValueError, match='API key limit reached'):
        await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Second', max_keys=1)

    # Verify only 1 key remains in the DB
    keys = await Users.get_user_api_keys_by_user_id(user_id)
    assert len(keys) == 1
    assert keys[0].id == k1.id


@pytest.mark.asyncio(loop_scope='module')
async def test_delete_user_api_key_by_id_emergency_killswitch(_db_lifecycle):
    """Verify delete_user_api_key_by_id deletes all keys for user (emergency kill switch)."""
    user_id, _ = await _create_test_user(role='user', email_prefix='killswitch')
    await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Named 1')
    await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Named 2')
    legacy_key = create_api_key()
    await Users.update_user_api_key_by_id(user_id, legacy_key)

    assert len(await Users.get_user_api_keys_by_user_id(user_id)) == 3

    # Admin emergency wipe
    assert await Users.delete_user_api_key_by_id(user_id) is True

    # All keys wiped
    assert len(await Users.get_user_api_keys_by_user_id(user_id)) == 0
    assert await Users.get_user_api_key_by_id(user_id) is None
