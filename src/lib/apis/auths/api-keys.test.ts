import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import {
	formatLocalDateInput,
	parseLocalEndOfDayEpoch
} from '$lib/components/chat/Settings/Account/ApiKeys.svelte';
import {
	createNamedAPIKey,
	deleteAPIKeyById,
	getAPIKeys,
	type ApiKeyCreatedRecord,
	type ApiKeyRecord
} from './index';
import { confirmation } from './reauth';

const makeJsonResponse = (body: unknown, ok = true, status = 200) => {
	const json = vi.fn().mockResolvedValue(body);
	return {
		ok,
		status,
		json,
		clone: () => ({ json: vi.fn().mockResolvedValue(body) })
	} as unknown as Response;
};

describe('auths multi-API-key client', () => {
	const token = 'test-jwt-token';
	let fetchMock: ReturnType<typeof vi.fn>;

	beforeEach(() => {
		fetchMock = vi.fn();
		vi.stubGlobal('fetch', fetchMock);
		vi.spyOn(console, 'error').mockImplementation(() => {});
	});

	afterEach(() => {
		confirmation.set(null);
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it('getAPIKeys sends GET /api/v1/auths/api_keys with Bearer header and returns records', async () => {
		const records: ApiKeyRecord[] = [
			{
				id: 'key_1',
				name: 'CI Pipeline',
				key_prefix: 'sk-...ab12',
				expires_at: 1800000000,
				last_used_at: null,
				created_at: 1700000000,
				updated_at: 1700000000,
				is_expired: false
			}
		];
		fetchMock.mockResolvedValueOnce(makeJsonResponse(records));

		const result = await getAPIKeys(token);

		expect(result).toEqual(records);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(fetchMock).toHaveBeenCalledWith('/api/v1/auths/api_keys', {
			method: 'GET',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json',
				Authorization: `Bearer ${token}`
			}
		});
	});

	it('getAPIKeys omits Authorization header for cookie sessions and includes it when token is supplied', async () => {
		fetchMock.mockResolvedValueOnce(makeJsonResponse([]));
		await getAPIKeys('');
		expect(fetchMock).toHaveBeenNthCalledWith(1, '/api/v1/auths/api_keys', {
			method: 'GET',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json'
			}
		});

		fetchMock.mockResolvedValueOnce(makeJsonResponse([]));
		await getAPIKeys('jwt-123');
		expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/v1/auths/api_keys', {
			method: 'GET',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json',
				Authorization: 'Bearer jwt-123'
			}
		});
	});

	it('createNamedAPIKey sends POST /api/v1/auths/api_keys with numeric expires_at', async () => {
		const created: ApiKeyCreatedRecord = {
			id: 'key_2',
			name: 'Personal Bot',
			key_prefix: 'sk-...cd34',
			expires_at: 1800000000,
			last_used_at: null,
			created_at: 1700000000,
			updated_at: 1700000000,
			is_expired: false,
			api_key: 'sk-secret-value-cd34'
		};
		fetchMock.mockResolvedValueOnce(makeJsonResponse(created, true, 201));

		const result = await createNamedAPIKey(token, {
			name: 'Personal Bot',
			expires_at: 1800000000
		});

		expect(result).toEqual(created);
		expect(fetchMock).toHaveBeenCalledWith('/api/v1/auths/api_keys', {
			method: 'POST',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json',
				Authorization: `Bearer ${token}`
			},
			body: JSON.stringify({ name: 'Personal Bot', expires_at: 1800000000 })
		});
	});

	it('createNamedAPIKey sends POST /api/v1/auths/api_keys with null expires_at', async () => {
		const created: ApiKeyCreatedRecord = {
			id: 'key_3',
			name: 'Permanent Integration',
			key_prefix: 'sk-...ef56',
			expires_at: null,
			last_used_at: null,
			created_at: 1700000000,
			updated_at: 1700000000,
			is_expired: false,
			api_key: 'sk-secret-value-ef56'
		};
		fetchMock.mockResolvedValueOnce(makeJsonResponse(created, true, 201));

		const result = await createNamedAPIKey(token, {
			name: 'Permanent Integration',
			expires_at: null
		});

		expect(result).toEqual(created);
		expect(fetchMock).toHaveBeenCalledWith('/api/v1/auths/api_keys', {
			method: 'POST',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json',
				Authorization: `Bearer ${token}`
			},
			body: JSON.stringify({ name: 'Permanent Integration', expires_at: null })
		});
	});

	it('createNamedAPIKey routes through confirmedPost and retries after step-up confirmation', async () => {
		const created: ApiKeyCreatedRecord = {
			id: 'key_4',
			name: 'Bot',
			key_prefix: 'sk-...gh78',
			expires_at: null,
			last_used_at: null,
			created_at: 1700000000,
			updated_at: 1700000000,
			is_expired: false,
			api_key: 'sk-secret-value-gh78'
		};
		fetchMock
			.mockResolvedValueOnce(makeJsonResponse({ detail: 'reauthentication_required' }, false, 403))
			.mockResolvedValueOnce(makeJsonResponse(created, true, 201));

		const promise = createNamedAPIKey('', { name: 'Bot', expires_at: null });
		await vi.waitFor(() => {
			expect(get(confirmation)).not.toBeNull();
		});
		expect(get(confirmation)?.action).toBe('key');
		get(confirmation)?.finish(true);

		const result = await promise;
		expect(result).toEqual(created);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(fetchMock).toHaveBeenNthCalledWith(1, '/api/v1/auths/api_keys', {
			method: 'POST',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json'
			},
			body: JSON.stringify({ name: 'Bot', expires_at: null })
		});
		expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/v1/auths/api_keys', {
			method: 'POST',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json'
			},
			body: JSON.stringify({ name: 'Bot', expires_at: null })
		});
	});

	it('createNamedAPIKey propagates AbortError when step-up confirmation is cancelled', async () => {
		fetchMock.mockResolvedValueOnce(
			makeJsonResponse({ detail: 'reauthentication_required' }, false, 403)
		);

		const promise = createNamedAPIKey('', { name: 'Bot', expires_at: null });
		await vi.waitFor(() => {
			expect(get(confirmation)).not.toBeNull();
		});
		get(confirmation)?.finish(false);

		await expect(promise).rejects.toSatisfy(
			(error: unknown) => error instanceof DOMException && error.name === 'AbortError'
		);
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('deleteAPIKeyById omits Authorization header for cookie sessions and includes it when token is supplied', async () => {
		fetchMock.mockResolvedValueOnce(makeJsonResponse(true));
		await deleteAPIKeyById('', 'key-1');
		expect(fetchMock).toHaveBeenNthCalledWith(1, '/api/v1/auths/api_keys/key-1', {
			method: 'DELETE',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json'
			}
		});

		fetchMock.mockResolvedValueOnce(makeJsonResponse(true));
		await deleteAPIKeyById('jwt-123', 'key-1');
		expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/v1/auths/api_keys/key-1', {
			method: 'DELETE',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json',
				Authorization: 'Bearer jwt-123'
			}
		});
	});

	it('deleteAPIKeyById sends DELETE with encodeURIComponent(id) and Bearer header', async () => {
		fetchMock.mockResolvedValueOnce(makeJsonResponse(true));

		const result = await deleteAPIKeyById(token, 'key/with spaces?1');

		expect(result).toBe(true);
		expect(fetchMock).toHaveBeenCalledWith('/api/v1/auths/api_keys/key%2Fwith%20spaces%3F1', {
			method: 'DELETE',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json',
				Authorization: `Bearer ${token}`
			}
		});
	});

	it('rejects with backend detail on 400 Bad Request', async () => {
		fetchMock.mockResolvedValueOnce(
			makeJsonResponse({ detail: 'Expiration timestamp must be in the future.' }, false, 400)
		);

		await expect(createNamedAPIKey(token, { name: 'Expired', expires_at: 1000 })).rejects.toBe(
			'Expiration timestamp must be in the future.'
		);
	});

	it('rejects with backend detail on 403 Forbidden', async () => {
		fetchMock.mockResolvedValueOnce(
			makeJsonResponse({ detail: 'API key creation is disabled' }, false, 403)
		);

		await expect(createNamedAPIKey(token, { name: 'Blocked', expires_at: null })).rejects.toBe(
			'API key creation is disabled'
		);
	});

	it('rejects with backend detail on 404 Not Found', async () => {
		fetchMock.mockResolvedValueOnce(makeJsonResponse({ detail: 'API key not found' }, false, 404));

		await expect(deleteAPIKeyById(token, 'missing-key')).rejects.toBe('API key not found');
	});

	it('rejects getAPIKeys with backend detail on non-OK response', async () => {
		fetchMock.mockResolvedValueOnce(makeJsonResponse({ detail: 'Not authenticated' }, false, 403));

		await expect(getAPIKeys(token)).rejects.toBe('Not authenticated');
	});
});

describe('ApiKeys date helpers', () => {
	describe('formatLocalDateInput', () => {
		it('formats current date as YYYY-MM-DD by default', () => {
			const formatted = formatLocalDateInput();
			expect(formatted).toMatch(/^\d{4}-\d{2}-\d{2}$/);
		});

		it('formats date with padded single-digit month and day', () => {
			const d = new Date(2026, 0, 5, 12, 0, 0); // Jan 5, 2026
			expect(formatLocalDateInput(d)).toBe('2026-01-05');
		});

		it('uses local calendar components even on late-evening hours where UTC rolls over to next day', () => {
			// In UTC-negative timezones (e.g. EST/EDT UTC-5), 23:45 on 2026-06-15 is 04:45 on 2026-06-16 UTC.
			const lateEvening = new Date(2026, 5, 15, 23, 45, 0);
			const localYear = lateEvening.getFullYear();
			const localMonth = String(lateEvening.getMonth() + 1).padStart(2, '0');
			const localDate = String(lateEvening.getDate()).padStart(2, '0');
			const expected = `${localYear}-${localMonth}-${localDate}`;

			expect(formatLocalDateInput(lateEvening)).toBe(expected);
			expect(formatLocalDateInput(lateEvening)).toBe('2026-06-15');
		});

		it('formats end-of-year dates correctly', () => {
			const d = new Date(2026, 11, 31, 23, 59, 59);
			expect(formatLocalDateInput(d)).toBe('2026-12-31');
		});
	});

	describe('parseLocalEndOfDayEpoch', () => {
		it('computes exact local end-of-day epoch for valid date string', () => {
			const dateStr = '2026-06-15';
			const expected = Math.floor(new Date(2026, 5, 15, 23, 59, 59, 999).getTime() / 1000);
			expect(parseLocalEndOfDayEpoch(dateStr)).toBe(expected);
		});

		it('computes local end-of-day epoch for valid leap day', () => {
			const dateStr = '2024-02-29';
			const expected = Math.floor(new Date(2024, 1, 29, 23, 59, 59, 999).getTime() / 1000);
			expect(parseLocalEndOfDayEpoch(dateStr)).toBe(expected);
		});

		it('rejects impossible leap day in non-leap year', () => {
			expect(parseLocalEndOfDayEpoch('2026-02-29')).toBeNull();
		});

		it('rejects impossible calendar dates', () => {
			expect(parseLocalEndOfDayEpoch('2026-02-31')).toBeNull();
			expect(parseLocalEndOfDayEpoch('2026-04-31')).toBeNull();
			expect(parseLocalEndOfDayEpoch('2026-11-31')).toBeNull();
		});

		it('rejects out-of-range month or day numbers', () => {
			expect(parseLocalEndOfDayEpoch('2026-13-01')).toBeNull();
			expect(parseLocalEndOfDayEpoch('2026-00-10')).toBeNull();
			expect(parseLocalEndOfDayEpoch('2026-05-00')).toBeNull();
			expect(parseLocalEndOfDayEpoch('2026-05-32')).toBeNull();
		});

		it('rejects malformed or non-date inputs', () => {
			expect(parseLocalEndOfDayEpoch('')).toBeNull();
			expect(parseLocalEndOfDayEpoch('bad')).toBeNull();
			expect(parseLocalEndOfDayEpoch('2026-5-1')).toBeNull();
			expect(parseLocalEndOfDayEpoch('2026/05/01')).toBeNull();
			expect(parseLocalEndOfDayEpoch('2026-05-01T23:59:59')).toBeNull();
		});
	});
});
