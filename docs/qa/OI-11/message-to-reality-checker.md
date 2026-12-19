# OI-11 Verification Proof Packet

**Ticket:** OI-11 (`[SEC-APIKEY-003/005/006/007/009/014] Enforce step-up reauth, same-origin CSRF, and admin/legacy parity in routers/auths.py and routers/users.py`)
**Screenshots:** N/A - Non-UI Backend Router Ticket

## Requirement Traceability Matrix

| Finding / Requirement | Implementation Location | Verification Test(s) |
| :--- | :--- | :--- |
| **SEC-APIKEY-006** Cookie same-origin CSRF guard on all 4 user API-key mutation routes | `backend/open_webui/routers/auths.py:1697-1701` (`_require_api_key_mutation_origin`), called in `generate_api_key` (`:1728`), `delete_api_key` (`:1765`), `create_user_api_key_endpoint` (`:1813`), `delete_user_api_key_endpoint` (`:1865`) | `test_cookie_csrf_same_origin_guard_all_six_mutation_routes` |
| **SEC-APIKEY-006** Cookie same-origin CSRF guard on both admin API-key mutation routes | `backend/open_webui/routers/users.py:1089-1092` (`rotate_user_api_key_by_id`), `:1146-1149` (`delete_user_api_key_by_id`) | `test_cookie_csrf_same_origin_guard_all_six_mutation_routes` |
| **SEC-APIKEY-009** `Cache-Control: no-store, no-cache, must-revalidate, private` and `Pragma: no-cache` on `POST /api_key` | `backend/open_webui/routers/auths.py:1724,1751-1752` (`generate_api_key`) | `test_self_revocation_when_disabled_and_legacy_endpoint_compat`, `test_cookie_csrf_same_origin_guard_all_six_mutation_routes` |
| **SEC-APIKEY-013** `SQLAlchemyError` mapped to HTTP `409 Conflict` across key creation/rotation endpoints | `backend/open_webui/routers/auths.py:1737-1741` (`generate_api_key`), `:1834-1838` (`create_user_api_key_endpoint`); `backend/open_webui/routers/users.py:1121-1125` (`rotate_user_api_key_by_id`) | `test_sqlalchemy_error_returns_409_conflict` |
| **SEC-APIKEY-014** `GET /api_keys` enforces `auth.enable_api_keys` and `features.api_keys` permission | `backend/open_webui/routers/auths.py:1796,1800` (`list_api_keys`) | `test_self_revocation_when_disabled_and_legacy_endpoint_compat`, `test_list_api_keys_requires_feature_permission` |
| **SEC-APIKEY-003** Step-up reauth required on `POST /api_keys` | `backend/open_webui/routers/auths.py:1815` (`create_user_api_key_endpoint`) | `test_step_up_reauth_required_for_create_and_admin_delete` |
| **SEC-APIKEY-007** Admin rotation blocks `pending` accounts and revokes all existing UUID named keys before issuing replacement `key_{user_id}` | `backend/open_webui/routers/users.py:1101-1102,1117-1118` (`rotate_user_api_key_by_id`) | `test_admin_rotate_revokes_all_named_keys_and_blocks_pending_and_non_human` |
| **SEC-APIKEY-005** Admin deletion requires human session (`get_human_user`), same-origin CSRF on cookie auth, and `require_recent_auth` | `backend/open_webui/routers/users.py:1143,1146-1149,1159` (`delete_user_api_key_by_id`) | `test_step_up_reauth_required_for_create_and_admin_delete`, `test_admin_rotate_revokes_all_named_keys_and_blocks_pending_and_non_human` |
| **Boundary** Non-cookie `Authorization: Bearer <fresh_session_jwt>` without `Origin` succeeds; `DELETE /api_key` returns `False` when only UUID keys exist and `GET /api_key` returns `404` | `backend/open_webui/routers/auths.py:1698-1700,1766,1784-1790` | `test_step_up_reauth_required_for_create_and_admin_delete`, `test_non_destructive_coexistence_legacy_and_named_keys` |

## Test & Static Check Evidence

- `docs/qa/OI-11/unit-test-results.txt`: `11 passed, 25 warnings in 3.28s` (`PYTEST_EXIT_CODE=0`)
- `docs/qa/OI-11/build-check.txt`: `ruff format --check` (`RUFF_FORMAT_CHECK_EXIT_CODE=0`, 3 files already formatted), `py_compile` (`PY_COMPILE_EXIT_CODE=0`)
- `docs/qa/OI-11/git-diff.patch`: scoped diff across the 3 owned files only
- `docs/qa/OI-11/changed-files-manifest.txt`: SHA-256 verification manifest
