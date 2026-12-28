import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, setAuthTokenProvider } from './api';

describe('api client', () => {
  afterEach(() => {
    setAuthTokenProvider(null);
    vi.restoreAllMocks();
  });

  it('attaches Authorization Bearer header when token provider is set', async () => {
    setAuthTokenProvider(async () => 'test-token-123');
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ repositories: [] }), { status: 200 }),
    );

    const result = await api.getRepositories();
    expect(result.repositories).toEqual([]);
    expect(fetchSpy).toHaveBeenCalledWith(
      '/api/repositories',
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: 'Bearer test-token-123',
        }),
      }),
    );
  });

  it('throws the server error message on non-OK responses', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ error: 'Invalid username or password.' }), { status: 401 }),
    );

    await expect(
      api.loginLocal({ username: 'alice', password: 'wrong' }),
    ).rejects.toThrow('Invalid username or password.');
  });

  it('builds report download URL with format query param', () => {
    expect(api.getReportDownloadUrl('scan-1', 'pdf')).toBe(
      '/api/reports/scan-1/download?format=pdf',
    );
  });
});