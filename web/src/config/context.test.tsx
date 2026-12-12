// @vitest-environment jsdom
import { act, renderHook, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ApiClient, ApiError, StaleRequest } from '../session/client';
import { ConfigProvider, needsFormFlush, toConfigIssue, useConfig } from './context';
import { cacheRuleDraft, defaultCacheRule } from '../model';
import { subscriptionDraft, type SubscriptionSource } from '../model/subscriptions';
import { presentIssue } from '../i18n';

const original = 'max_inflight = 10\n';
const edited = 'max_inflight = 11\n';
const baseSettings = { max_inflight: 10, cache: { rules: [] }, web: null, dot: null, doh: null, doq: null };

function fixture(handler?: (path: string, method: string, body: unknown) => Promise<unknown>) {
  const request = vi.fn(async (path: string, method = 'GET', body?: unknown) => {
    if (handler) return handler(path, method, body);
    if (path === 'config' && method === 'GET') return { toml: original, revision: 1, has_backup: false };
    if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
    if (path === 'config/preview') return { toml: edited, settings: { ...baseSettings, max_inflight: 11 } };
    if (path === 'config/validate') return { restart_required: true };
    throw new Error(`Unexpected ${method} ${path}`);
  });
  return { request, api: { request } as unknown as ApiClient };
}

function mount(api: ApiClient, refreshSession: () => Promise<void> = async () => {}) {
  return renderHook(() => useConfig(), { wrapper: ({ children }) => <ConfigProvider api={api} active refreshSession={refreshSession}>{children}</ConfigProvider> });
}

describe('single configuration draft', () => {
  it('reviews the proposed settings without changing the editable draft or writing configuration', async () => {
    const { api, request } = fixture();
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.updateField('max_inflight', '11'));
    const draft = hook.result.current.draft;
    await expect(hook.result.current.review()).resolves.toMatchObject({ toml: edited, impact: { restart_required: true } });
    expect(hook.result.current.draft).toBe(draft);
    expect(request).toHaveBeenLastCalledWith('config/validate', 'POST', { toml: edited });
    expect(request.mock.calls.some(([, method]) => method === 'PUT')).toBe(false);
  });

  it('keeps disabled and conditional raw fields without counting or previewing them', async () => {
    const settings = { ...baseSettings, filter: { block_response: 'nodata', block_ipv4: null } };
    const { api, request } = fixture(async (path) => {
      if (path === 'config') return { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: original, settings };
      throw new Error(path);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft).not.toBeNull());
    const listen = { address: '127.0.0.1', port: '' };
    act(() => {
      hook.result.current.setOptional('dot', true);
      hook.result.current.updateField('dot.listen', listen);
      hook.result.current.updateField('filter.block_response', 'custom_ip');
      hook.result.current.updateField('filter.block_ipv4', '192.0.2.4');
    });
    expect(hook.result.current.changes).toBeGreaterThan(0);
    act(() => {
      hook.result.current.setOptional('dot', false);
      hook.result.current.updateField('filter.block_response', 'nodata');
    });
    expect(hook.result.current.changes).toBe(0);
    await act(async () => { expect(await hook.result.current.preview()).toBe(original); });
    expect(request.mock.calls.some(([path]) => path === 'config/preview')).toBe(false);
    expect(hook.result.current.draft?.fields).toEqual({ 'dot.listen': listen, 'filter.block_ipv4': '192.0.2.4' });
    act(() => hook.result.current.setOptional('dot', true));
    expect(hook.result.current.changes).toBe(2);
  });

  it.each([[401, 'UNAUTHORIZED'], [409, 'SESSION_CHANGED'], [409, 'TRANSPORT_CHANGED']] as const)(
    'unlocks a configuration write rejected with %s %s after the binding is cleared', async (status, code) => {
      const api = new ApiClient(vi.fn(async (url: string, init?: RequestInit) => {
        const respond = (value: unknown, responseStatus = 200) => new Response(JSON.stringify(value), { status: responseStatus });
        if (url === '/api/config' && init?.method === 'PUT') return respond({ error: { code, message: 'Rejected' } }, status);
        if (url === '/api/config') return respond({ toml: original, revision: 1, has_backup: false });
        if (url === '/api/config/parse') return respond({ toml: original, settings: baseSettings });
        if (url === '/api/config/preview') return respond({ toml: edited, settings: { ...baseSettings, max_inflight: 11 } });
        if (url === '/api/config/validate') return respond({ restart_required: false, transport_change: null });
        throw new Error(url);
      }) as typeof fetch);
      api.replaceBinding('binding');
      api.setAuthEventHandler(() => api.replaceBinding(null));
      const hook = mount(api);
      await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
      act(() => hook.result.current.updateField('max_inflight', '11'));
      await act(async () => {
        const prepared = await hook.result.current.prepareSave();
        await expect(hook.result.current.commitPrepared(prepared)).rejects.toMatchObject({ status, code });
      });
      expect(api.currentBinding).toBeNull();
      expect(hook.result.current.locked).toBe(false);
      expect(hook.result.current.draft?.unknownApply).toBe(false);
    });

  it('merges edits made during the reactivation read and ignores a stale session read', async () => {
    const remote = { toml: 'remote', revision: 2, has_backup: true };
    const remoteSettings = { ...baseSettings, max_tcp_connections: 5 };
    let nextRead: Promise<unknown> | undefined;
    const { api, request } = fixture(async (path, _method, body) => {
      if (path === 'config') return nextRead ?? { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') {
        const { toml } = body as { toml: string };
        return { toml, settings: toml === remote.toml ? remoteSettings : baseSettings };
      }
      if (path === 'config/preview') {
        const { toml, changes } = body as { toml: string; changes: object };
        return { toml: toml === remote.toml ? 'merged' : edited, settings: { ...(toml === remote.toml ? remoteSettings : baseSettings), ...changes } };
      }
      throw new Error(path);
    });
    let active = true;
    const hook = renderHook(useConfig, { wrapper: ({ children }) => <ConfigProvider api={api} active={active} refreshSession={async () => {}}>{children}</ConfigProvider> });
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    const reactivate = () => { active = false; hook.rerender(); active = true; hook.rerender(); };
    let resolve!: (value: unknown) => void;
    nextRead = new Promise((done) => { resolve = done; });
    reactivate();
    expect(request.mock.calls.filter(([path]) => path === 'config')).toHaveLength(2);
    act(() => hook.result.current.updateField('max_inflight', '11'));
    await act(async () => resolve(remote));
    expect(hook.result.current.draft).toMatchObject({ revision: 2, merged: true, settings: { max_inflight: 11, max_tcp_connections: 5 } });
    expect(request.mock.calls.filter(([path]) => path === 'config')).toHaveLength(2);
    let reject!: (reason: unknown) => void;
    nextRead = new Promise((_resolve, fail) => { reject = fail; });
    reactivate();
    await act(async () => reject(new StaleRequest()));
    expect(hook.result.current.error).toBeNull();
    expect(hook.result.current.draft?.settings.max_inflight).toBe(11);
  });

  it('counts only changed listeners, normalized cache rules and subscription sources', async () => {
    const rule = { ...defaultCacheRule(), name: 'example.test' };
    const source: SubscriptionSource = { id: 'a', name: 'A', url: 'https://example.test/list', format: 'domain_list', enabled: true, auto_update: true, update_interval_hours: 24 };
    const settings = { ...baseSettings, cache: { rules: [rule] }, filter_subscriptions: { sources: [source] } };
    const { api } = fixture(async (path) => {
      if (path === 'config') return { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: original, settings };
      throw new Error(path);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.setOptional('dot', true));
    expect(hook.result.current.changes).toBe(1);
    act(() => {
      hook.result.current.setOptional('dot', false);
      hook.result.current.setRules([{ ...cacheRuleDraft(rule), name: ' example.test ' }]);
      hook.result.current.setSources([{ ...subscriptionDraft(source), update_interval_hours: '024' }]);
    });
    expect(hook.result.current.dirty).toBe(false);
    expect(needsFormFlush(hook.result.current.draft)).toBe(true);
    act(() => hook.result.current.setSources([{ ...subscriptionDraft(source), update_interval_hours: '' }]));
    expect(hook.result.current.changes).toBe(1);
  });

  it('restores the saved TOML after reverting a previewed field', async () => {
    const { api } = fixture();
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.updateField('max_inflight', '11'));
    await act(async () => { expect(await hook.result.current.preview()).toBe(edited); });
    expect(hook.result.current.dirty).toBe(true);
    act(() => hook.result.current.updateField('max_inflight', '10'));
    await act(async () => { expect(await hook.result.current.preview()).toBe(original); });
    expect(hook.result.current.dirty).toBe(false);
    expect(hook.result.current.draft?.settings).toBe(hook.result.current.draft?.base);
  });

  it('stops subscription downloads when the draft is discarded', async () => {
    const source: SubscriptionSource = { id: 'a', name: 'A', url: 'https://example.test/a', format: 'domain_list', enabled: true, auto_update: false, update_interval_hours: 24 };
    const sources = [source, { ...source, id: 'b', url: 'https://example.test/b' }];
    let finish!: (result: unknown) => void;
    const status = new Promise((resolve) => { finish = resolve; });
    const { api, request } = fixture(async (path) => {
      if (path === 'config') return { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: original, settings: { ...baseSettings, filter_subscriptions: { enabled: true, sources: [] } } };
      if (path === 'config/preview') return { toml: edited, settings: { ...baseSettings, filter_subscriptions: { enabled: true, sources } } };
      if (path === 'filter/subscriptions/prepare') return { operation_id: 'first' };
      if (path === 'filter/subscriptions') return status;
      throw new Error(path);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.setSources(sources.map((item) => subscriptionDraft(item))));
    await expect(hook.result.current.review()).resolves.toMatchObject({ impact: null, toml: edited });
    expect(request.mock.calls.filter(([path]) => path.startsWith('filter/') || path === 'config/validate')).toHaveLength(0);
    let pending!: Promise<unknown>;
    await act(async () => { pending = hook.result.current.prepareSave(); });
    expect(request.mock.calls.at(-1)?.[0]).toBe('filter/subscriptions');
    act(() => hook.result.current.discard());
    await act(async () => {
      finish({ recent_operation: { id: 'first', status: 'succeeded' } });
      await expect(pending).rejects.toThrow('app.draftChanged');
    });
    expect(request.mock.calls.filter(([path]) => path === 'filter/subscriptions/prepare')).toHaveLength(1);
    expect(request.mock.calls.filter(([path]) => path === 'config/validate')).toHaveLength(0);
  });

  it('shares update settings and prevents new edits while an installation is active', async () => {
    const { api, request } = fixture();
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => {
      hook.result.current.updateField('updates.auto_check', false);
      hook.result.current.updateField('updates.check_interval_hours', '12');
    });
    await act(async () => { await hook.result.current.preview(); });
    expect(request.mock.calls.find(([path]) => path === 'config/preview')?.[2]).toMatchObject({ changes: { updates: { auto_check: false, check_interval_hours: 12 } } });
    act(() => hook.result.current.setUpdateLocked(true));
    const before = hook.result.current.draft;
    act(() => { hook.result.current.updateField('max_inflight', '50'); hook.result.current.setToml('changed'); });
    expect(hook.result.current.draft).toBe(before);
    expect(hook.result.current.locked).toBe(true);
    expect(hook.result.current.busy).toBe(true);
    const refused = await hook.result.current.prepareSave().catch((reason: unknown) => reason);
    expect(presentIssue(toConfigIssue(refused), 'en')).toBe('Another change is in progress. Try again shortly.');
    act(() => hook.result.current.setUpdateLocked(false));
    expect(hook.result.current.locked).toBe(false);
    hook.unmount();
  });
  it('previews storage, persistence and HTTP/3 through the existing shared draft', async () => {
    const settings = { ...baseSettings, cache: { rules: [], persistence: { enabled: false, max_bytes: 1048576 } },
      storage: { flush_interval_ms: 1000 }, statistics: { retention_secs: 3600 },
      doh: { listen: '[::]:0', cert_file: '/cert.pem', key_file: '/key.pem', http3: false } };
    const { api, request } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: original, settings };
      if (path === 'config/preview') return { toml: edited, settings, transport_change: null };
      if (path === 'config/validate') return { restart_required: false, transport_change: null };
      throw new Error(`Unexpected ${method} ${path}: ${JSON.stringify(body)}`);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => {
      hook.result.current.updateField('cache.persistence.enabled', true);
      hook.result.current.updateField('storage.flush_interval_ms', '500');
      hook.result.current.updateField('statistics.retention_secs', '7200');
      hook.result.current.updateField('doh.http3', true);
    });
    let prepared!: Awaited<ReturnType<typeof hook.result.current.prepareSave>>;
    await act(async () => { prepared = await hook.result.current.prepareSave(); });
    expect(request.mock.calls.find(([path]) => path === 'config/preview')?.[2]).toEqual({ toml: original, changes: {
      cache: { persistence: { enabled: true } }, storage: { flush_interval_ms: 500 },
      statistics: { retention_secs: 7200 }, doh: { http3: true },
    } });
    expect(prepared.restart_required).toBe(false);
    expect(request.mock.calls.some(([path, method]) => path === 'config' && method === 'PUT')).toBe(false);
  });

  it('previews the global block response and removes custom addresses once another response is chosen', async () => {
    const filter = { enabled: true, block_exact: [], block_suffix: [], allow_exact: [], allow_suffix: [], block_response: 'custom_ip', block_ipv4: '192.0.2.1', blocked_ttl_secs: 10 };
    const { api, request } = fixture(async (path, method) => {
      if (path === 'config' && method === 'GET') return { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: original, settings: { ...baseSettings, filter } };
      if (path === 'config/preview') return { toml: edited, settings: { ...baseSettings, filter }, transport_change: null };
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => {
      hook.result.current.updateField('filter.block_ipv6', ' 2001:db8::1 ');
      hook.result.current.updateField('filter.blocked_ttl_secs', '60');
    });
    await act(async () => { await hook.result.current.preview(); });
    expect(request.mock.calls.at(-1)?.[2]).toEqual({ toml: original, changes: { filter: { block_ipv6: '2001:db8::1', blocked_ttl_secs: 60 } } });
    act(() => hook.result.current.updateField('filter.block_response', 'nxdomain'));
    await act(async () => { await hook.result.current.preview(); });
    expect(request.mock.calls.at(-1)?.[2]).toEqual({ toml: edited, changes: { filter: { block_response: 'nxdomain', block_ipv4: null } } });
  });
  it('projects a new console access name and confirms an HTTPS to HTTP save explicitly', async () => {
    const change = { to: 'http', next_origin: 'http://192.0.2.20:3000', requires_http_confirmation: true } as const;
    const { api, request } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/preview') return { toml: edited, settings: { ...baseSettings, web: { public_host: 'dns.example.com' } }, transport_change: change };
      if (path === 'config/validate') return { restart_required: true, transport_change: change };
      if (path === 'config' && method === 'PUT') return { revision: 2, transport_change: change };
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.updateField('web.public_host', 'dns.example.com'));
    let prepared!: Awaited<ReturnType<typeof hook.result.current.prepareSave>>;
    await act(async () => { prepared = await hook.result.current.prepareSave(); });
    const previewCall = request.mock.calls.find(([path]) => path === 'config/preview');
    expect(previewCall?.[2]).toMatchObject({ changes: { web: { public_host: 'dns.example.com' } } });
    expect(prepared.transportChange).toEqual(change);
    let result!: Awaited<ReturnType<typeof hook.result.current.commitPrepared>>;
    await act(async () => { result = await hook.result.current.commitPrepared(prepared); });
    expect(result.transportChange).toEqual(change);
    expect(request.mock.calls.find(([path, method]) => path === 'config' && method === 'PUT')?.[2])
      .toMatchObject({ allow_http_downgrade: true, revision: 1 });
  });

  it('keeps raw public_host text for Rust validation and previews direct TOML edits', async () => {
    const { api, request } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/preview') return { toml: (body as { toml: string }).toml, settings: baseSettings, transport_change: null };
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.updateField('web.public_host', ' dns.example.com '));
    await act(async () => { await hook.result.current.preview(); });
    expect(request.mock.calls.find(([path]) => path === 'config/preview')?.[2])
      .toMatchObject({ changes: { web: { public_host: ' dns.example.com ' } } });
    act(() => hook.result.current.setToml(`${original}\n[web]\npublic_host = "dns.example.com"\n`));
    await act(async () => { await hook.result.current.preview(); });
    expect(request.mock.calls.filter(([path]) => path === 'config/preview').at(-1)?.[2])
      .toMatchObject({ changes: {} });
  });

  it('previews rollback before sending the downgrade confirmation flag', async () => {
    const change = { to: 'http', next_origin: null, requires_http_confirmation: true } as const;
    const { api, request } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return { toml: original, revision: 1, has_backup: true };
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/rollback/preview') return { transport_change: change };
      if (path === 'config/rollback') return { revision: 2, transport_change: change };
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    let prepared!: Awaited<ReturnType<typeof hook.result.current.previewRollback>>;
    await act(async () => { prepared = await hook.result.current.previewRollback(); });
    await act(async () => { await hook.result.current.rollback(prepared!); });
    expect(request.mock.calls.find(([path]) => path === 'config/rollback')?.[2])
      .toMatchObject({ revision: 1, allow_http_downgrade: true });
  });

  it('refreshes session transport after an acknowledged same-origin save', async () => {
    let saved = false;
    const refreshSession = vi.fn(async () => {});
    const { api } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return saved
        ? { toml: edited, revision: 2, has_backup: true }
        : { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/preview') return { toml: edited, settings: { ...baseSettings, max_inflight: 11 }, transport_change: null };
      if (path === 'config/validate') return { restart_required: true, transport_change: null };
      if (path === 'config' && method === 'PUT') { saved = true; return { revision: 2, transport_change: null }; }
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api, refreshSession);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.updateField('max_inflight', '11'));
    let prepared!: Awaited<ReturnType<typeof hook.result.current.prepareSave>>;
    await act(async () => { prepared = await hook.result.current.prepareSave(); });
    await act(async () => { await hook.result.current.commitPrepared(prepared); });
    expect(refreshSession).toHaveBeenCalledTimes(1);
    expect(hook.result.current.draft?.revision).toBe(2);
  });

  it('refreshes session transport after an acknowledged same-origin rollback', async () => {
    let restored = false;
    const refreshSession = vi.fn(async () => {});
    const { api } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return restored
        ? { toml: edited, revision: 2, has_backup: true }
        : { toml: original, revision: 1, has_backup: true };
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/rollback/preview') return { transport_change: null };
      if (path === 'config/rollback') { restored = true; return { revision: 2, transport_change: null }; }
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api, refreshSession);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    let prepared!: Awaited<ReturnType<typeof hook.result.current.previewRollback>>;
    await act(async () => { prepared = await hook.result.current.previewRollback(); });
    await act(async () => { await hook.result.current.rollback(prepared!); });
    expect(refreshSession).toHaveBeenCalledTimes(1);
    expect(hook.result.current.draft?.revision).toBe(2);
  });

  it('does not let a delayed preview erase newer raw input', async () => {
    let release!: (value: unknown) => void;
    const deferred = new Promise<unknown>((resolve) => { release = resolve; });
    const { api } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/preview') return deferred;
      throw new Error(`Unexpected ${path}`);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.updateField('max_inflight', '11'));
    let pending!: Promise<string>;
    act(() => { pending = hook.result.current.preview(); });
    act(() => hook.result.current.updateField('max_inflight', '12'));
    release({ toml: edited, settings: { ...baseSettings, max_inflight: 11 } });
    await expect(pending).rejects.toThrow('app.draftChanged');
    expect(hook.result.current.draft?.fields.max_inflight).toBe('12');
    expect(hook.result.current.draft?.toml).toBe(original);
  });

  it('keeps the submitted snapshot uncertain after a disconnected PUT and unchanged read', async () => {
    const refreshSession = vi.fn(async () => {});
    let remoteApplied = false;
    const { api, request } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return remoteApplied
        ? { toml: edited, revision: 2, has_backup: true }
        : { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/preview') return { toml: edited, settings: { ...baseSettings, max_inflight: 11 } };
      if (path === 'config/validate') return { restart_required: true };
      if (path === 'config' && method === 'PUT') throw new ApiError(0, 'NETWORK', 'disconnected');
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api, refreshSession);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.updateField('max_inflight', '11'));
    let prepared!: Awaited<ReturnType<typeof hook.result.current.prepareSave>>;
    await act(async () => { prepared = await hook.result.current.prepareSave(); });
    expect(prepared.toml).toBe(edited);
    await act(async () => { await expect(hook.result.current.commitPrepared(prepared)).rejects.toMatchObject({ code: 'NETWORK' }); });
    expect(hook.result.current.draft?.pendingApply).toEqual({ toml: edited, revision: 1 });
    act(() => hook.result.current.updateField('max_inflight', '12'));
    expect(hook.result.current.draft?.fields.max_inflight).toBeUndefined();
    let outcome = '';
    await act(async () => { outcome = await hook.result.current.resolveUnknown(); });
    expect(outcome).toBe('pending');
    expect(hook.result.current.draft?.unknownApply).toBe(true);
    expect(request.mock.calls.filter(([path, method]) => path === 'config' && method === 'PUT')).toHaveLength(1);
    expect(refreshSession).not.toHaveBeenCalled();
    remoteApplied = true;
    await act(async () => { outcome = await hook.result.current.resolveUnknown(); });
    expect(outcome).toBe('applied');
    expect(refreshSession).toHaveBeenCalledTimes(1);
    expect(request.mock.calls.filter(([path, method]) => path === 'config' && method === 'PUT')).toHaveLength(1);
  });

  it('keeps acknowledged save successful when its subsequent refresh fails', async () => {
    let gets = 0;
    const { api } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') {
        gets += 1;
        if (gets > 1) throw new ApiError(0, 'NETWORK', 'refresh disconnected');
        return { toml: original, revision: 1, has_backup: false };
      }
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/preview') return { toml: edited, settings: { ...baseSettings, max_inflight: 11 } };
      if (path === 'config/validate') return { restart_required: true };
      if (path === 'config' && method === 'PUT') return { revision: 2 };
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.updateField('max_inflight', '11'));
    let prepared!: Awaited<ReturnType<typeof hook.result.current.prepareSave>>;
    await act(async () => { prepared = await hook.result.current.prepareSave(); });
    let refreshed = true;
    await act(async () => { refreshed = (await hook.result.current.commitPrepared(prepared)).refreshed; });
    expect(refreshed).toBe(false);
    expect(hook.result.current.draft?.revision).toBe(2);
    expect(hook.result.current.draft?.original).toBe(edited);
    expect(hook.result.current.draft?.stale).toBe(false);
    expect(hook.result.current.draft?.unknownApply).toBe(false);
    expect(hook.result.current.error).toBe('app.savedRefreshFailed');
  });

  it('treats a broken successful PUT response as an unknown outcome', async () => {
    const { api } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/preview') return { toml: edited, settings: { ...baseSettings, max_inflight: 11 } };
      if (path === 'config/validate') return { restart_required: true };
      if (path === 'config' && method === 'PUT') throw new ApiError(200, 'BAD_RESPONSE', 'truncated JSON');
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    act(() => hook.result.current.updateField('max_inflight', '11'));
    let prepared!: Awaited<ReturnType<typeof hook.result.current.prepareSave>>;
    await act(async () => { prepared = await hook.result.current.prepareSave(); });
    await act(async () => { await expect(hook.result.current.commitPrepared(prepared)).rejects.toMatchObject({ code: 'BAD_RESPONSE' }); });
    expect(hook.result.current.draft?.unknownApply).toBe(true);
    expect(hook.result.current.locked).toBe(true);
  });

  it.each(['validate', 'review'] as const)('does not report a %s result for a newer draft', async (operation) => {
    let release!: (value: unknown) => void;
    const deferred = new Promise<unknown>((resolve) => { release = resolve; });
    const { api } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return { toml: original, revision: 1, has_backup: false };
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/validate') return deferred;
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    let pending!: Promise<unknown>;
    act(() => { pending = hook.result.current[operation](); });
    act(() => hook.result.current.updateField('max_inflight', '12'));
    release({ restart_required: true });
    await expect(pending).rejects.toThrow('app.draftChanged');
  });

  it('freezes an uncertain rollback and never retries it during reconciliation', async () => {
    let rollbacks = 0;
    const { api } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') return { toml: original, revision: 1, has_backup: true };
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/rollback/preview') return { transport_change: null };
      if (path === 'config/rollback') { rollbacks += 1; throw new ApiError(0, 'NETWORK', 'disconnected'); }
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    let prepared!: Awaited<ReturnType<typeof hook.result.current.previewRollback>>;
    await act(async () => { prepared = await hook.result.current.previewRollback(); });
    await act(async () => { await expect(hook.result.current.rollback(prepared!)).rejects.toMatchObject({ code: 'NETWORK' }); });
    expect(hook.result.current.draft?.pendingRollback).toEqual({ revision: 1 });
    expect(hook.result.current.locked).toBe(true);
    let outcome = '';
    await act(async () => { outcome = await hook.result.current.resolveUnknown(); });
    expect(outcome).toBe('pending');
    expect(rollbacks).toBe(1);
  });

  it('refreshes session transport when reconciliation confirms an acknowledged rollback', async () => {
    let reads = 0;
    const refreshSession = vi.fn(async () => {});
    const { api, request } = fixture(async (path, method, body) => {
      if (path === 'config' && method === 'GET') {
        reads += 1;
        if (reads === 1) return { toml: original, revision: 1, has_backup: true };
        if (reads === 2) throw new ApiError(0, 'NETWORK', 'refresh disconnected');
        return { toml: edited, revision: 2, has_backup: true };
      }
      if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: baseSettings };
      if (path === 'config/rollback/preview') return { transport_change: null };
      if (path === 'config/rollback') return { revision: 2, transport_change: null };
      throw new Error(`Unexpected ${method} ${path}`);
    });
    const hook = mount(api, refreshSession);
    await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
    let prepared!: Awaited<ReturnType<typeof hook.result.current.previewRollback>>;
    await act(async () => { prepared = await hook.result.current.previewRollback(); });
    await act(async () => { await hook.result.current.rollback(prepared!); });
    expect(hook.result.current.draft?.unknownApply).toBe(true);
    expect(refreshSession).toHaveBeenCalledTimes(1);
    let outcome = '';
    await act(async () => { outcome = await hook.result.current.resolveUnknown(); });
    expect(outcome).toBe('applied');
    expect(refreshSession).toHaveBeenCalledTimes(2);
    expect(request.mock.calls.filter(([path]) => path === 'config/rollback')).toHaveLength(1);
  });

  describe('a save that meets a configuration saved elsewhere', () => {
    const remoteToml = 'max_inflight = 10\nmax_tcp_connections = 5\n';
    function conflictFixture(remoteSettings: Record<string, unknown>) {
      let remote = false;
      return fixture(async (path, method, body) => {
        if (path === 'config' && method === 'GET') return remote
          ? { toml: remoteToml, revision: 2, has_backup: true }
          : { toml: original, revision: 1, has_backup: false };
        if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: (body as { toml: string }).toml === remoteToml ? remoteSettings : baseSettings };
        if (path === 'config/preview') {
          const { toml, changes } = body as { toml: string; changes: Record<string, unknown> };
          return toml === remoteToml
            ? { toml: 'merged', settings: { ...remoteSettings, ...changes } }
            : { toml: edited, settings: { ...baseSettings, max_inflight: 11 } };
        }
        if (path === 'config/validate') return { restart_required: false, transport_change: null };
        if (path === 'config' && method === 'PUT') {
          if ((body as { revision: number }).revision === 1) { remote = true; throw new ApiError(409, 'REVISION', 'Configuration changed; reload before saving'); }
          return { revision: 3, restart_required: false, transport_change: null };
        }
        throw new Error(`Unexpected ${method} ${path}`);
      });
    }
    async function saveEdit(hook: ReturnType<typeof mount>) {
      await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
      act(() => hook.result.current.updateField('max_inflight', '11'));
      let prepared!: Awaited<ReturnType<typeof hook.result.current.prepareSave>>;
      await act(async () => { prepared = await hook.result.current.prepareSave(); });
      let result!: Awaited<ReturnType<typeof hook.result.current.commitPrepared>>;
      await act(async () => { result = await hook.result.current.commitPrepared(prepared); });
      return result;
    }

    it('reloads and merges non-overlapping edits, keeping the draft for another save', async () => {
      const { api, request } = conflictFixture({ ...baseSettings, max_tcp_connections: 5 });
      const hook = mount(api);
      const result = await saveEdit(hook);
      expect(result.reconciled).toBe('merged');
      expect(request.mock.calls.filter(([path]) => path === 'config/preview').at(-1)?.[2]).toEqual({ toml: remoteToml, changes: { max_inflight: 11 } });
      const draft = hook.result.current.draft!;
      expect([draft.revision, draft.original, draft.toml, draft.merged, draft.conflict]).toEqual([2, remoteToml, 'merged', true, null]);
      expect(draft.settings).toMatchObject({ max_inflight: 11, max_tcp_connections: 5 });
      expect(hook.result.current.dirty).toBe(true);
      expect(hook.result.current.error).toBeNull();
      let prepared!: Awaited<ReturnType<typeof hook.result.current.prepareSave>>;
      await act(async () => { prepared = await hook.result.current.prepareSave(); });
      expect(prepared.revision).toBe(2);
    });

    it('keeps overlapping edits and lets the administrator keep their own', async () => {
      const { api, request } = conflictFixture({ ...baseSettings, max_inflight: 20 });
      const hook = mount(api);
      const result = await saveEdit(hook);
      expect(result.reconciled).toBe('conflict');
      expect(hook.result.current.draft?.conflict?.paths).toEqual(['max_inflight']);
      expect(hook.result.current.draft?.toml).toBe(edited);
      await expect(hook.result.current.prepareSave()).rejects.toThrow();
      await act(async () => { await hook.result.current.resolveConflict('mine'); });
      expect(request.mock.calls.filter(([path]) => path === 'config/preview').at(-1)?.[2]).toEqual({ toml: remoteToml, changes: { max_inflight: 11 } });
      expect(hook.result.current.draft).toMatchObject({ revision: 2, original: remoteToml, toml: 'merged', conflict: null, merged: true });
    });

    it('can take the other change instead, discarding the draft', async () => {
      const { api } = conflictFixture({ ...baseSettings, max_inflight: 20 });
      const hook = mount(api);
      await saveEdit(hook);
      await act(async () => { await hook.result.current.resolveConflict('theirs'); });
      expect(hook.result.current.draft).toMatchObject({ revision: 2, original: remoteToml, toml: remoteToml, conflict: null });
      expect(hook.result.current.dirty).toBe(false);
    });

    it.each(['mine', 'theirs'] as const)('recovers from a cross-field merge rejection by keeping %s', async (choice) => {
      const local = { ...baseSettings, storage: { max_database_bytes: 40_000_000 }, query_log: { max_bytes: 18_000_000 } };
      const remoteSettings = { ...local, query_log: { max_bytes: 32_000_000 } };
      const issue = new ApiError(422, 'INVALID_CONFIG', 'query_log.max_bytes exceeds storage.max_database_bytes');
      let remote = false;
      const { api, request } = fixture(async (path, method, body) => {
        if (path === 'config' && method === 'GET') return { toml: remote ? remoteToml : original, revision: remote ? 2 : 1, has_backup: remote };
        if (path === 'config/parse') return { toml: (body as { toml: string }).toml, settings: remote ? remoteSettings : local };
        if (path === 'config/preview') {
          const { toml, changes } = body as { toml: string; changes: { storage: typeof local.storage } };
          if (toml === remoteToml && changes.storage.max_database_bytes < remoteSettings.query_log.max_bytes) throw issue;
          const settings = { ...(toml === remoteToml ? remoteSettings : local), ...changes };
          return { toml: toml === remoteToml ? 'merged' : edited, settings };
        }
        if (path === 'config/validate') return { transport_change: null, restart_required: false };
        if (path === 'config' && method === 'PUT') { remote = true; throw new ApiError(409, 'REVISION', 'Changed'); }
        throw new Error(path);
      });
      const hook = mount(api);
      await waitFor(() => expect(hook.result.current.draft?.revision).toBe(1));
      act(() => hook.result.current.updateField('storage.max_database_bytes', '24000000'));
      await act(async () => {
        const prepared = await hook.result.current.prepareSave();
        expect((await hook.result.current.commitPrepared(prepared)).reconciled).toBe('conflict');
      });
      expect(hook.result.current.draft).toMatchObject({
        revision: 1, settings: { storage: { max_database_bytes: 24_000_000 } },
        conflict: { issue, paths: [], remote: { revision: 2 }, remoteSettings },
      });
      if (choice === 'mine') {
        await act(async () => { await expect(hook.result.current.resolveConflict('mine')).rejects.toBe(issue); });
        act(() => hook.result.current.updateField('storage.max_database_bytes', '36000000'));
      }
      await act(async () => hook.result.current.resolveConflict(choice));
      expect(hook.result.current.draft).toMatchObject({ revision: 2, conflict: null, settings: {
        storage: { max_database_bytes: choice === 'mine' ? 36_000_000 : 40_000_000 }, query_log: remoteSettings.query_log,
      } });
      if (choice === 'mine') expect(request.mock.calls.at(-1)).toEqual(['config/preview', 'POST', {
        toml: remoteToml, changes: { storage: { max_database_bytes: 36_000_000 } },
      }]);
    });
  });
});
