# OI-12 Verification Packet for Reality Checker

Ticket: `OI-12` (`[SEC-APIKEY-003/008/011] Fix Account.svelte markup, cookie-session getAccessToken auth, confirmedPost step-up, and Hide secret scrubbing`)

## Changed Files

1. `src/lib/apis/auths/index.ts`
2. `src/lib/components/chat/Settings/Account.svelte`
3. `src/lib/components/chat/Settings/Account/ApiKeys.svelte`
4. `src/lib/apis/auths/api-keys.test.ts`

## Requirement-to-Evidence Mapping

### 1. SEC-APIKEY-008: Cookie-session `getAccessToken` auth and `Account.svelte` markup fix
- `src/lib/apis/auths/index.ts`:
  - Lines 631-661: `apiKeysRequest` restricted to `'GET' | 'DELETE'`, defaults `token: string = getAccessToken()`, passes `credentials: 'same-origin'`, and conditionally spreads `...(token && { Authorization: \`Bearer ${token}\` })` so empty cookie-session tokens never emit `Authorization: Bearer undefined` or `Authorization: Bearer `.
  - Lines 663-665: `getAPIKeys(token: string = getAccessToken())`.
  - Lines 683-693: `deleteAPIKeyById(token: string = getAccessToken(), id: string)`.
- `src/lib/components/chat/Settings/Account.svelte`:
  - Lines 539-544: Removed duplicate stray closing `</div>` and `{/if}` tags after `{#if hasShownAPIKeys} ... {/if}`.
- `src/lib/components/chat/Settings/Account/ApiKeys.svelte`:
  - Line 35: Imported `{ getAccessToken } from '$lib/stores/session'`.
  - Line 163 (`loadKeys`), Line 191 (`createKeyHandler`), Line 237 (`revokeKeyHandler`): Replaced all 3 `localStorage.token` usages with `getAccessToken()`.
- Tests (`src/lib/apis/auths/api-keys.test.ts`):
  - `getAPIKeys omits Authorization header for cookie sessions and includes it when token is supplied`
  - `deleteAPIKeyById omits Authorization header for cookie sessions and includes it when token is supplied`
  - `getAPIKeys sends GET /api/v1/auths/api_keys with Bearer header and returns records`
  - `deleteAPIKeyById sends DELETE with encodeURIComponent(id) and Bearer header`

### 2. SEC-APIKEY-003: `confirmedPost` step-up confirmation for `createNamedAPIKey`
- `src/lib/apis/auths/index.ts`:
  - Lines 667-681: `createNamedAPIKey` resolves `const effectiveToken = token || getAccessToken();`, invokes `confirmedPost('/auths/api_keys', 'key', body, effectiveToken)`, lets `DOMException('AbortError')` propagate untouched, parses JSON safely with `.catch(() => null)`, throws `result?.detail ?? 'Failed to create API key'` when `!response.ok`, throws `new Error('Failed to create API key')` when `!result`, and returns `result as ApiKeyCreatedRecord`.
- `src/lib/components/chat/Settings/Account/ApiKeys.svelte`:
  - Line 205 (`createKeyHandler`): Ignores cancelled step-up confirmation (`if (error instanceof DOMException && error.name === 'AbortError') return;`) before calling `toast.error(formatError(error))`.
- Tests (`src/lib/apis/auths/api-keys.test.ts`):
  - `createNamedAPIKey routes through confirmedPost and retries after step-up confirmation`
  - `createNamedAPIKey propagates AbortError when step-up confirmation is cancelled`
  - `createNamedAPIKey sends POST /api/v1/auths/api_keys with numeric expires_at`
  - `createNamedAPIKey sends POST /api/v1/auths/api_keys with null expires_at`

### 3. SEC-APIKEY-011: Scrub revealed secret when hiding API keys section
- `src/lib/components/chat/Settings/Account.svelte`:
  - Line 541: Passed `visible={showAPIKeys}` into `<ApiKeys visible={showAPIKeys} />`.
- `src/lib/components/chat/Settings/Account/ApiKeys.svelte`:
  - Line 43: Declared `export let visible = true;`.
  - Line 105: Added reactive guard `$: if (!visible && revealedKey) dismissRevealedKey();` to clear `revealedKey`, `revealedKeyId`, `revealedKeyCopied`, and `copyResetTimer` immediately on Hide.

### 4. SEC-APIKEY-012: Bidirectional character isolation for rendered key names
- `src/lib/components/chat/Settings/Account/ApiKeys.svelte`:
  - Line 464: Wrapped `{key.name}` in `<bdi>{key.name}</bdi>`.

## Verification Summary

- Unit tests (`docs/qa/OI-12/unit-test-results.txt`): `npx vitest run src/lib/apis/auths/api-keys.test.ts` passed (`22` passed, `0` failed, `EXIT_CODE=0`).
- Build checks (`docs/qa/OI-12/build-check.txt`):
  - `npx prettier --check`: `EXIT_CODE=0` (all 4 files formatted).
  - `node scripts/i18n/check.mjs`: `EXIT_CODE=0` (`i18n: translation placeholders verified.`).
  - `npx eslint`: `0` errors in `index.ts`, `api-keys.test.ts`, and `ApiKeys.svelte`; `4` pre-existing errors in untouched lines of `Account.svelte` (lines 9, 29, 35, 196) now surfaced because the stray markup removal fixed parsing (`ESLINT_EXIT_CODE=1`).
- No new `$i18n.t(...)` keys were introduced.
- Live browser screenshot verification is covered in downstream E2E ticket `OI-14`.
- Git diff: `docs/qa/OI-12/git-diff.patch`.
- SHA-256 manifest: `docs/qa/OI-12/changed-files-manifest.txt`.
