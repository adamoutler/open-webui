from __future__ import annotations

import asyncio
import atexit
import hashlib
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

from fastapi import Depends, FastAPI, HTTPException, Request, Response
import httpx
from pydantic import ValidationError
import pytest
import pytest_asyncio
from sqlalchemy import select, update
from starlette.datastructures import Headers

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
from open_webui.utils import auth as auth_utils
from open_webui.utils.auth import (
    check_api_key_endpoint,
    create_api_key,
    create_token,
    get_current_user,
    get_optional_verified_user_from_request,
    get_verified_human_user,
)


def _sha256(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode()).hexdigest()


def _make_fake_request(
    path: str = '/api/v1/models',
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    enable_api_keys: bool = True,
):
    from types import SimpleNamespace

    state = SimpleNamespace(enable_api_keys=enable_api_keys)
    return SimpleNamespace(
        scope={'path': path},
        headers=Headers(headers or {}),
        cookies=dict(cookies or {}),
        state=state,
    )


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
# Positive: Multi-key CRUD, SHA-256 storage, duplicate names, masking, ordering
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_multi_key_creation_sha256_storage_duplicate_names_and_ordering(_db_lifecycle):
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

    # Verify DB stores SHA-256 digest (never plaintext raw key) and hint metadata
    async with get_async_db() as session:
        row_1 = await session.get(ApiKey, created_1.id)
        assert row_1 is not None
        assert row_1.key == _sha256(key_1)
        assert row_1.key != key_1
        assert row_1.data == {'name': 'Personal Bot', 'hint': f'{key_1[:3]}…{key_1[-4:]}'}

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

    # SEC-APIKEY-012: NFC normalization preserves canonical form
    decomposed = 'Cafe\u0301 Key'
    nfc_form = ApiKeyCreateForm(name=decomposed)
    assert nfc_form.name == 'Café Key'

    max_len_form = ApiKeyCreateForm(name='x' * 100)
    assert len(max_len_form.name) == 100

    # SEC-APIKEY-012: reject ASCII control chars, Unicode BiDi (\u202e), zero-width (\u200b), private-use (\ue000)
    for bad_name in [
        '',
        '   ',
        'x' * 101,
        'bad\x00key',
        'bad\nkey',
        'bad\x1fkey',
        'bad\x7fkey',
        'bad\u202ekey',
        'bad\u200bkey',
        'bad\ufeffkey',
        'bad\ue000key',
    ]:
        with pytest.raises(ValidationError):
            ApiKeyCreateForm(name=bad_name)

    # Expiry timestamp validation
    assert ApiKeyCreateForm(name='Valid', expires_at=None).expires_at is None
    assert ApiKeyCreateForm(name='Valid', expires_at=0).expires_at == 0
    assert ApiKeyCreateForm(name='Valid', expires_at=-100).expires_at == -100
    assert ApiKeyCreateForm(name='Valid', expires_at=253402300799).expires_at == 253402300799

    for overflow_ts in [253402300800, 9999999999999999999999999]:
        with pytest.raises(ValidationError, match='exceeds maximum supported date'):
            ApiKeyCreateForm(name='Overflow', expires_at=overflow_ts)

    # Response kwargs name coercion and hint normalization
    now_ts = int(time.time())
    dummy_key = ApiKey(
        id='test-id',
        user_id='test-user',
        key=_sha256('sk-1234567890abcdef'),
        data={'name': None, 'hint': 'sk-…cdef'},
        expires_at=None,
        last_used_at=None,
        created_at=now_ts,
        updated_at=now_ts,
    )
    kwargs = _api_key_response_kwargs(dummy_key, now_ts)
    assert kwargs['name'] == 'Default'
    assert kwargs['key_prefix'] == 'sk-...cdef'

    dummy_key.data = {'name': ''}
    assert _api_key_response_kwargs(dummy_key, now_ts)['name'] == 'Default'
    assert _api_key_response_kwargs(dummy_key, now_ts)['key_prefix'] == 'sk-...****'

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
# SEC-APIKEY-001: Archived & pending user rejection without last_used_at write
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_get_user_by_api_key_rejects_archived_pending_and_oversized(_db_lifecycle):
    user_id, _ = await _create_test_user(role='user', email_prefix='sql-filter')
    admin_id, _ = await _create_test_user(role='admin', email_prefix='sql-admin')
    pending_id, _ = await _create_test_user(role='pending', email_prefix='sql-pending')

    # Empty or oversized (>256 chars) keys return None immediately
    assert await Users.get_user_by_api_key('') is None
    assert await Users.get_user_by_api_key('x' * 257) is None

    user_key = create_api_key()
    admin_key = create_api_key()
    pending_key = create_api_key()

    user_rec = await Users.create_user_api_key(user_id=user_id, key=user_key, name='User Key')
    await Users.create_user_api_key(user_id=admin_id, key=admin_key, name='Admin Key')
    pending_rec = await Users.create_user_api_key(user_id=pending_id, key=pending_key, name='Pending Key')

    # Active user & admin resolve
    assert (await Users.get_user_by_api_key(user_key)).id == user_id
    assert (await Users.get_user_by_api_key(admin_key)).id == admin_id

    # Pending user rejected in SQL without touching last_used_at
    assert await Users.get_user_by_api_key(pending_key) is None
    async with get_async_db() as session:
        row_pending = await session.get(ApiKey, pending_rec.id)
        assert row_pending is not None
        assert row_pending.last_used_at is None

    # Archived user (with row still in ApiKey) rejected in SQL without updating last_used_at
    async with get_async_db() as session:
        await session.execute(update(ApiKey).where(ApiKey.id == user_rec.id).values(last_used_at=None))
        await session.execute(update(User).where(User.id == user_id).values(archived_at=int(time.time())))
        await session.commit()

    assert await Users.get_user_by_api_key(user_key) is None
    async with get_async_db() as session:
        row_user = await session.get(ApiKey, user_rec.id)
        assert row_user is not None
        assert row_user.last_used_at is None


# ---------------------------------------------------------------------------
# SEC-APIKEY-002: set_archived deletes ApiKey rows so keys never reactivate
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_set_archived_deletes_api_keys_permanently(_db_lifecycle):
    user_id, _ = await _create_test_user(role='user', email_prefix='archive-wipe')
    admin_id, _ = await _create_test_user(role='admin', email_prefix='archive-admin')

    named_key = create_api_key()
    legacy_key = create_api_key()
    await Users.create_user_api_key(user_id=user_id, key=named_key, name='Named')
    await Users.update_user_api_key_by_id(user_id, legacy_key)
    assert len(await Users.get_user_api_keys_by_user_id(user_id)) == 2

    archived_user = await Users.set_archived(user_id, archived_by=admin_id)
    assert archived_user is not None and archived_user.archived_at is not None
    assert await Users.get_user_api_keys_by_user_id(user_id) == []
    assert await Users.get_user_by_api_key(named_key) is None
    assert await Users.get_user_by_api_key(legacy_key) is None

    # Restoring the user must NOT reactivate pre-archival keys
    restored_user = await Users.set_archived(user_id, archived_by=None)
    assert restored_user is not None and restored_user.archived_at is None
    assert await Users.get_user_api_keys_by_user_id(user_id) == []
    assert await Users.get_user_by_api_key(named_key) is None
    assert await Users.get_user_by_api_key(legacy_key) is None


# ---------------------------------------------------------------------------
# SEC-APIKEY-007: Legacy slot hint isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_get_user_api_key_hint_by_id_isolates_legacy_slot(_db_lifecycle):
    user_id, _ = await _create_test_user(role='user', email_prefix='hint-iso')
    now = int(time.time())

    # Named key only -> legacy hint lookup must return None
    named_key = create_api_key()
    await Users.create_user_api_key(user_id=user_id, key=named_key, name='Named Only')
    assert await Users.get_user_api_key_hint_by_id(user_id) is None

    # Create legacy key -> returns legacy hint
    legacy_key = create_api_key()
    await Users.update_user_api_key_by_id(user_id, legacy_key)
    assert await Users.get_user_api_key_hint_by_id(user_id) == f'{legacy_key[:3]}…{legacy_key[-4:]}'

    # Expired legacy key -> must return None (must not fall back to named key)
    async with get_async_db() as session:
        await session.execute(update(ApiKey).where(ApiKey.id == f'key_{user_id}').values(expires_at=now - 60))
        await session.commit()
    assert await Users.get_user_api_key_hint_by_id(user_id) is None


# ---------------------------------------------------------------------------
# SEC-APIKEY-013: Unexpired-only quota counting & missing user ValueError
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_quota_counts_unexpired_only_and_rejects_missing_user(_db_lifecycle):
    user_id, _ = await _create_test_user(role='user', email_prefix='quota-exp')
    now = int(time.time())

    # Missing user raises ValueError('User not found') for both create and update
    missing_uid = str(uuid.uuid4())
    with pytest.raises(ValueError, match='User not found'):
        await Users.create_user_api_key(user_id=missing_uid, key=create_api_key(), name='Ghost')
    with pytest.raises(ValueError, match='User not found'):
        await Users.update_user_api_key_by_id(missing_uid, create_api_key())

    # Insert 2 expired keys; with max_keys=2 they must NOT block new key creation
    await Users.create_user_api_key(
        user_id=user_id, key=create_api_key(), name='Exp 1', expires_at=now - 10, max_keys=2
    )
    await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Exp 2', expires_at=now - 1, max_keys=2)

    active_1 = await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Active 1', max_keys=2)
    active_2 = await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Active 2', max_keys=2)
    assert active_1.id != active_2.id

    # Third active key exceeds max_keys=2
    with pytest.raises(ValueError, match='API key limit reached'):
        await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Active 3', max_keys=2)

    # Legacy slot creation also respects unexpired quota
    with pytest.raises(ValueError, match='API key limit reached'):
        await Users.update_user_api_key_by_id(user_id, create_api_key(), max_keys=2)


# ---------------------------------------------------------------------------
# Negative: CSPRNG entropy, IDOR, legacy preservation, last_used_at failure
# ---------------------------------------------------------------------------


def test_create_api_key_uses_256_bit_csprng_hex():
    key_1 = create_api_key()
    key_2 = create_api_key()
    assert re.fullmatch(r'sk-[0-9a-f]{64}', key_1) is not None
    assert re.fullmatch(r'sk-[0-9a-f]{64}', key_2) is not None
    assert key_1 != key_2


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

    # Legacy update stores SHA-256 hash and hint
    legacy_raw = create_api_key()
    assert await Users.update_user_api_key_by_id(other_id, legacy_raw) is True
    assert await Users.get_user_api_key_hint_by_id(other_id) == f'{legacy_raw[:3]}…{legacy_raw[-4:]}'
    assert await Users.delete_user_api_key_by_id(other_id) is True
    assert await Users.get_user_api_key_hint_by_id(other_id) is None

    # delete_user_by_id removes all ApiKey rows for that user on SQLite (no orphan rows)
    await Users.create_user_api_key(user_id=owner_id, key=create_api_key(), name='K3')
    assert len(await Users.get_user_api_keys_by_user_id(owner_id)) == 2

    assert await Users.delete_user_by_id(owner_id) is True
    async with get_async_db() as session:
        leftover = (await session.execute(select(ApiKey).where(ApiKey.user_id == owner_id))).scalars().all()
        assert leftover == []


@pytest.mark.asyncio(loop_scope='module')
async def test_update_user_api_key_preserves_named_keys(_db_lifecycle):
    """Verify update_user_api_key_by_id narrows deletion strictly to key_{id} and hashes the secret."""
    user_id, _ = await _create_test_user(role='user', email_prefix='legacy-update')

    k_named_1 = await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Named Key 1')
    k_named_2 = await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Named Key 2')

    legacy_key_1 = create_api_key()
    assert await Users.update_user_api_key_by_id(user_id, legacy_key_1) is True

    listed = await Users.get_user_api_keys_by_user_id(user_id)
    listed_ids = {k.id for k in listed}
    assert {k_named_1.id, k_named_2.id, f'key_{user_id}'}.issubset(listed_ids)

    async with get_async_db() as session:
        legacy_row = await session.get(ApiKey, f'key_{user_id}')
        assert legacy_row is not None
        assert legacy_row.key == _sha256(legacy_key_1)
        assert legacy_row.data == {'name': 'Default', 'hint': f'{legacy_key_1[:3]}…{legacy_key_1[-4:]}'}

    legacy_key_2 = create_api_key()
    assert await Users.update_user_api_key_by_id(user_id, legacy_key_2) is True

    listed_after = await Users.get_user_api_keys_by_user_id(user_id)
    assert len(listed_after) == 3

    async with get_async_db() as session:
        legacy_row_after = await session.get(ApiKey, f'key_{user_id}')
        assert legacy_row_after is not None
        assert legacy_row_after.key == _sha256(legacy_key_2)


@pytest.mark.asyncio(loop_scope='module')
async def test_get_user_by_api_key_handles_last_used_at_exception(_db_lifecycle, monkeypatch):
    """Verify get_user_by_api_key materializes user before last_used_at and handles commit failure gracefully."""
    user_id, _ = await _create_test_user(role='user', email_prefix='commit-fail')
    key = create_api_key()
    await Users.create_user_api_key(user_id=user_id, key=key, name='Graceful Fail Key')

    stale_ts = int(time.time()) - 200
    async with get_async_db() as session:
        await session.execute(update(ApiKey).where(ApiKey.key == _sha256(key)).values(last_used_at=stale_ts))
        await session.commit()

    from sqlalchemy.ext.asyncio import AsyncSession

    async def mock_commit(self):
        raise RuntimeError('Simulated database error during last_used_at commit')

    monkeypatch.setattr(AsyncSession, 'commit', mock_commit)

    resolved = await Users.get_user_by_api_key(key)
    assert resolved is not None
    assert resolved.id == user_id


@pytest.mark.asyncio(loop_scope='module')
async def test_delete_user_api_key_by_id_emergency_killswitch(_db_lifecycle):
    """Verify delete_user_api_key_by_id deletes all keys for user (emergency kill switch)."""
    user_id, _ = await _create_test_user(role='user', email_prefix='killswitch')
    await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Named 1')
    await Users.create_user_api_key(user_id=user_id, key=create_api_key(), name='Named 2')
    await Users.update_user_api_key_by_id(user_id, create_api_key())

    assert len(await Users.get_user_api_keys_by_user_id(user_id)) == 3
    assert await Users.delete_user_api_key_by_id(user_id) is True
    assert len(await Users.get_user_api_keys_by_user_id(user_id)) == 0
    assert await Users.get_user_api_key_hint_by_id(user_id) is None


# ---------------------------------------------------------------------------
# SEC-APIKEY-004 / 008 / 010 / 002: Auth middleware hardening (utils/auth.py)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio(loop_scope='module')
async def test_custom_api_key_header_rejects_non_sk_prefix(_db_lifecycle, monkeypatch):
    monkeypatch.setattr(auth_utils, 'CUSTOM_API_KEY_HEADER', 'X-API-Key')
    user_id, user_stamp = await _create_test_user(role='user', email_prefix='custom-hdr')
    jwt_token = create_token({'id': user_id, 'typ': 'automation', 'session_stamp': user_stamp})

    # get_current_user rejects non-sk- custom header with 401
    req = _make_fake_request(headers={'X-API-Key': jwt_token})
    resp = Response()
    with pytest.raises(HTTPException) as exc_info:
        await get_current_user(req, resp, None, auth_token=None)
    assert exc_info.value.status_code == 401
    assert exc_info.value.detail == ERROR_MESSAGES.INVALID_TOKEN

    # get_optional_verified_user_from_request returns None for non-sk- custom header
    req_opt = _make_fake_request(headers={'X-API-Key': jwt_token})
    assert await get_optional_verified_user_from_request(req_opt) is None


@pytest.mark.asyncio(loop_scope='module')
async def test_via_cookie_anti_spoofing_and_cookie_preservation(_db_lifecycle, monkeypatch):
    monkeypatch.setattr(auth_utils, 'CUSTOM_API_KEY_HEADER', 'X-API-Key')
    user_id, user_stamp = await _create_test_user(role='user', email_prefix='cookie-spoof')
    jwt_token = create_token({'id': user_id, 'typ': 'automation', 'session_stamp': user_stamp})

    captured_via_cookie: list[bool] = []

    async def fake_get_token_user(decoded, *, via_cookie=False):
        captured_via_cookie.append(via_cookie)
        return None

    monkeypatch.setattr(auth_utils, 'get_token_user', fake_get_token_user)

    # Non-cookie Authorization header + ambient cookie must set via_cookie=False
    # AND must NOT delete valid browser cookies on failure
    from fastapi.security import HTTPAuthorizationCredentials

    req_header = _make_fake_request(
        cookies={'token': 'valid-browser-cookie', 'oauth_id_token': 'oid', 'oauth_session_id': 'osid'}
    )
    resp_header = Response()
    with pytest.raises(HTTPException):
        await get_current_user(
            req_header,
            resp_header,
            None,
            auth_token=HTTPAuthorizationCredentials(scheme='Bearer', credentials=jwt_token),
        )
    assert req_header.state.via_cookie is False
    assert captured_via_cookie[-1] is False
    assert 'set-cookie' not in resp_header.headers

    # Cookie-originated failure sets via_cookie=True AND deletes auth cookies
    req_cookie = _make_fake_request(cookies={'token': jwt_token, 'oauth_id_token': 'oid', 'oauth_session_id': 'osid'})
    resp_cookie = Response()
    with pytest.raises(HTTPException):
        await get_current_user(req_cookie, resp_cookie, None, auth_token=None)
    assert req_cookie.state.via_cookie is True
    assert captured_via_cookie[-1] is True
    set_cookie_headers = resp_cookie.headers.getlist('set-cookie')
    assert any('token=' in h for h in set_cookie_headers)
    assert any('oauth_id_token=' in h for h in set_cookie_headers)
    assert any('oauth_session_id=' in h for h in set_cookie_headers)


@pytest.mark.asyncio(loop_scope='module')
async def test_trusted_email_header_enforced_on_api_key_auth(_db_lifecycle, monkeypatch):
    monkeypatch.setattr(auth_utils, 'WEBUI_AUTH_TRUSTED_EMAIL_HEADER', 'X-Forwarded-Email')
    user_id, _ = await _create_test_user(role='user', email_prefix='trusted-email')
    user = await Users.get_user_by_id(user_id)
    assert user is not None

    api_key = create_api_key()
    await Users.create_user_api_key(user_id=user_id, key=api_key, name='Trusted Header Key')

    from fastapi.security import HTTPAuthorizationCredentials

    # Matching trusted email header succeeds
    req_match = _make_fake_request(headers={'X-Forwarded-Email': user.email.upper()})
    resolved = await get_current_user(
        req_match,
        Response(),
        None,
        auth_token=HTTPAuthorizationCredentials(scheme='Bearer', credentials=api_key),
    )
    assert resolved.id == user_id
    assert req_match.state.via_cookie is False

    # Mismatched trusted email header fails with 401 in get_current_user
    req_mismatch = _make_fake_request(headers={'X-Forwarded-Email': 'other@example.com'})
    with pytest.raises(HTTPException) as exc_info:
        await get_current_user(
            req_mismatch,
            Response(),
            None,
            auth_token=HTTPAuthorizationCredentials(scheme='Bearer', credentials=api_key),
        )
    assert exc_info.value.status_code == 401
    assert exc_info.value.detail == 'User mismatch. Please sign in again.'

    # Optional auth returns None on mismatch and user on match
    opt_mismatch = _make_fake_request(
        headers={'Authorization': f'Bearer {api_key}', 'X-Forwarded-Email': 'other@example.com'}
    )
    assert await get_optional_verified_user_from_request(opt_mismatch) is None

    opt_match = _make_fake_request(headers={'Authorization': f'Bearer {api_key}', 'X-Forwarded-Email': user.email})
    opt_user = await get_optional_verified_user_from_request(opt_match)
    assert opt_user is not None and opt_user.id == user_id


def test_check_api_key_endpoint_trailing_slash_root_and_traversal():
    cfg = {
        'auth.api_key.endpoint_restrictions': True,
        'auth.api_key.allowed_endpoints': '/api/v1/models/, /api/v1/chats',
    }
    # Allowed exact and subpath (trailing slash stripped from allowlist)
    check_api_key_endpoint(_make_fake_request('/api/v1/models'), cfg)
    check_api_key_endpoint(_make_fake_request('/api/v1/models/list'), cfg)
    check_api_key_endpoint(_make_fake_request('/api/v1/chats'), cfg)

    # Disallowed prefix confusion and unrelated endpoint
    with pytest.raises(HTTPException) as exc:
        check_api_key_endpoint(_make_fake_request('/api/v1/models2'), cfg)
    assert exc.value.status_code == 403

    # Path traversal segment '..' rejected even under allowed prefix
    with pytest.raises(HTTPException) as exc_trav:
        check_api_key_endpoint(_make_fake_request('/api/v1/models/../admin'), cfg)
    assert exc_trav.value.status_code == 403

    # Root '/' allowlist entry allows normal paths but still rejects '..'
    cfg_root = {
        'auth.api_key.endpoint_restrictions': True,
        'auth.api_key.allowed_endpoints': '/',
    }
    check_api_key_endpoint(_make_fake_request('/anything/here'), cfg_root)
    with pytest.raises(HTTPException) as exc_root_trav:
        check_api_key_endpoint(_make_fake_request('/anything/../secret'), cfg_root)
    assert exc_root_trav.value.status_code == 403


@pytest.mark.asyncio(loop_scope='module')
async def test_get_verified_human_user_rejects_archived_and_pending():
    app = FastAPI()

    @app.get('/human-verified')
    async def _protected(user=Depends(get_verified_human_user)):
        return {'id': user.id, 'role': user.role}

    # Test dependency directly with active, pending, and archived UserModel instances
    now = int(time.time())
    from open_webui.models.users import UserModel

    active_user = UserModel(
        id='u1', email='u1@example.com', name='Active', role='user', last_active_at=now, created_at=now, updated_at=now
    )
    pending_user = UserModel(
        id='u2',
        email='u2@example.com',
        name='Pending',
        role='pending',
        last_active_at=now,
        created_at=now,
        updated_at=now,
    )
    archived_user = UserModel(
        id='u3',
        email='u3@example.com',
        name='Archived',
        role='admin',
        archived_at=now,
        last_active_at=now,
        created_at=now,
        updated_at=now,
    )

    assert await get_verified_human_user(user=active_user) is active_user
    for bad_user in (None, pending_user, archived_user):
        with pytest.raises(HTTPException) as exc_info:
            await get_verified_human_user(user=bad_user)
        assert exc_info.value.status_code == 401
        assert exc_info.value.detail == ERROR_MESSAGES.ACCESS_PROHIBITED
