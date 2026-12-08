import { afterEach, expect, it, vi } from 'vitest';
import { CodeIntelClient } from './client';

const client = new CodeIntelClient('');
afterEach(() => vi.unstubAllGlobals());

it.each([403, 503, 500])('preserves server errors from both endpoints for HTTP %i', async (status) => {
  const body = { success: false, error: 'Message from the server' };
  vi.stubGlobal('fetch', async () => Response.json(body, { status }));
  expect(await client.callTool({ tool: 'find_symbols', args: {} })).toEqual(body);
  expect(await client.getGraph({ repo: 'sample', view: 'call' })).toEqual(body);
});

it('reports the HTTP status when a failed request has no structured message', async () => {
  vi.stubGlobal('fetch', async () => new Response('unavailable', { status: 503 }));
  await expect(client.getGraph({ repo: 'sample', view: 'call' })).rejects.toThrow(/503/);
});
