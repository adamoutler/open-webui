# Forensic Verification Map - OI-10

- **Ticket:** `OI-10` — `[SEC-APIKEY-001/002/004/010/012/013] Harden API key data layer (models/users.py) and auth middleware (utils/auth.py) post-upstream merge`
- **Browser UI Screenshots:** `N/A - Non-UI Backend Ticket` (pure data layer and auth middleware ticket).

## Requirement-to-Implementation & Test Traceability

1. **`SEC-APIKEY-001` (`UsersTable.get_user_by_api_key`, `backend/open_webui/models/users.py` L532-L576):**
   - Removed the obsolete `Auth` import/join and removed `Auth.active.is_(True)` filter.
   - Filters in SQL on `ApiKey.key == api_key_hash`, `User.archived_at.is_(None)`, `User.role.in_({'user', 'admin'})`, and `or_(ApiKey.expires_at.is_(None), ApiKey.expires_at > now)` prior to any `ApiKey.last_used_at` update or `UserModel` return.
   - Tested in `test_multi_key_creation_duplicate_names_masking_and_ordering`, `test_api_key_expiration_and_throttled_last_used_at`, and `test_get_user_by_api_key_rejects_archived_pending_and_oversized`.

2. **`SEC-APIKEY-002` (`UsersTable.set_archived`, `backend/open_webui/models/users.py` L999-L1021; `get_verified_human_user`, `backend/open_webui/utils/auth.py` L911-L918):**
   - `set_archived` deletes all `ApiKey` rows for `id` when `archived_by` is set so pre-archival keys cannot reactivate after restore.
   - `get_verified_human_user` enforces `is_verified_user(user)` (`not user.archived_at` and role in `{'user', 'admin'}`).
   - Tested in `test_set_archived_deletes_api_keys_permanently` and `test_get_verified_human_user_rejects_archived_and_pending`.

3. **`SEC-APIKEY-007` (`UsersTable.get_user_api_key_hint_by_id`, `backend/open_webui/models/users.py` L1062-L1075):**
   - Queries strictly `ApiKey.user_id == id`, `ApiKey.id == f'key_{id}'`, and `or_(ApiKey.expires_at.is_(None), ApiKey.expires_at > now)` for 1:1 legacy slot symmetry with `DELETE /api/v1/auths/api_key`.
   - Tested in `test_get_user_api_key_hint_by_id_isolates_legacy_slot`.

4. **`SEC-APIKEY-012` (`ApiKeyCreateForm.validate_name`, `backend/open_webui/models/users.py` L326-L338):**
   - Normalizes `v` via `unicodedata.normalize('NFC', v)` and rejects any character in Unicode categories `{'Cc', 'Cf', 'Cn', 'Co', 'Cs'}` (blocking BiDi overrides `\u202e`, zero-width `\u200b`, C0/C1 controls, and surrogates).
   - Tested in `test_format_api_key_prefix_and_create_form_validation`.

5. **`SEC-APIKEY-013` (`UsersTable.update_user_api_key_by_id` L1077-L1109 & `UsersTable.create_user_api_key` L1117-L1163):**
   - Checks `locked_user_id = await session.scalar(select(User.id).where(User.id == ...).with_for_update())` is not `None` (raising `ValueError('User not found')` otherwise) and counts only unexpired keys (`or_(ApiKey.expires_at.is_(None), ApiKey.expires_at > now_ts)`) toward `max_keys`.
   - Tested in `test_quota_counts_unexpired_only_and_rejects_missing_user` and `test_idor_delete_max_keys_cap_and_delete_user_cleanup`.

6. **`SEC-APIKEY-004` & `SEC-APIKEY-008` (`get_current_user` L425-L568 & `get_optional_verified_user_from_request` L691-L728 in `backend/open_webui/utils/auth.py`):**
   - Sets `request.state.via_cookie = from_cookie`.
   - Rejects non-`sk-` credentials supplied in `CUSTOM_API_KEY_HEADER` (`HTTP 401` in `get_current_user`, `None` in `get_optional_verified_user_from_request`).
   - Passes `via_cookie=from_cookie` to `get_token_user` and `get_verified_user_by_token`.
   - Deletes session cookies inside `except Exception` only `if from_cookie:`.
   - Tested in `test_custom_api_key_header_rejects_non_sk_prefix` and `test_via_cookie_anti_spoofing_and_cookie_preservation`.

7. **`SEC-APIKEY-010` (`WEBUI_AUTH_TRUSTED_EMAIL_HEADER` & `check_api_key_endpoint` L571-L592 in `backend/open_webui/utils/auth.py`):**
   - Enforces `WEBUI_AUTH_TRUSTED_EMAIL_HEADER` email match on `sk-` API key authentication in `get_current_user` and `get_optional_verified_user_from_request`.
   - Normalizes trailing slashes (`'/' if p == '/' else p.rstrip('/')`) and blocks `'..'` path segments in `check_api_key_endpoint`.
   - Tested in `test_trusted_email_header_enforced_on_api_key_auth` and `test_check_api_key_endpoint_trailing_slash_root_and_traversal`.

## Verification Artifacts
- `docs/qa/OI-10/git-diff.patch`: Scoped unified diff across `models/users.py`, `utils/auth.py`, and `test_api_keys_model.py` (`0` new dependencies, `0` migrations).
- `docs/qa/OI-10/unit-test-results.txt`: `17 passed in 3.71s`, `PYTEST_EXIT_CODE=0`.
- `docs/qa/OI-10/build-check.txt`: `ruff format --check` (`RUFF_EXIT=0`) and `py_compile` (`PY_COMPILE_EXIT=0`).
- `docs/qa/OI-10/changed-files-manifest.txt`: Verified `sha256sum` manifest of all touched and proof files.
