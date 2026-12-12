// @vitest-environment jsdom
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ApiError } from "../../../session/client";
import type { ApiClient } from "../../../session/client";
import { LogsPage } from "../LogsPage";
import { OverviewPage } from "../OverviewPage";
import { averageLatencyMillis, cacheBreakdown, cacheHitRate, histogramRows, isolatedPoints, trendSeries, type HistorySample, type StatusView } from "../metrics";
import type { LogEntry, LogListResponse } from "../logs";
import { storage } from './fixtures';

afterEach(() => { cleanup(); vi.restoreAllMocks(); });
beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function showModal() { this.setAttribute("open", ""); };
  HTMLDialogElement.prototype.close = function close() { this.removeAttribute("open"); this.dispatchEvent(new Event("close")); };
});

function fakeApi(handler: (path: string, body?: unknown) => unknown): ApiClient {
  return { request: vi.fn(async (path: string, _method?: string, body?: unknown) => handler(path, body)) } as unknown as ApiClient;
}

const status: StatusView = {
  lifecycle_phase: 'stable',
  running: true, last_error: null, listen: "127.0.0.1:5353", uptime_seconds: 3600, generation: 2,
  dns_health: { state: 'running', ready: true, generation: 2, changed_at_ms: Date.now(), code: null }, resolution_mode: 'forward', diagnostics: { cache: null, upstreams: null, recursion: null, quic: { scope: 'process', doq: { handshake_inflight: 0, handshake_established: 0, stream_inflight: 0, stream_response_handed_to_transport: 0 }, doh3: { handshake_inflight: 0, handshake_established: 0, stream_inflight: 0, stream_response_handed_to_transport: 0 } } },
  metrics: {
    counters: { requests: 100, cache_hits: 30, cache_misses: 70, query_blocked: 2, response_blocked: 3,
      upstream_failures: 4, responses_noerror: 80, responses_nxdomain: 10, responses_servfail: 5, responses_refused: 3, responses_other: 2 },
    request_inflight: 1,
    request_latency: { count: 10, sum_micros: 25_000, buckets: [{ upper_bound_micros: 1_000, count: 3 }, { upper_bound_micros: null, count: 10 }] },
  },
  storage, cache_persistence: { saved: 0, restored: 0, skipped: 0, bytes: 0, reason: 'no_clean_snapshot' }, listeners: null, cache: null,
  doh_listen: null, doh_http3: false, certificates: { certificate_generation: 0, roles: [], last_reload: null },
};

const entry: LogEntry = {
  id: 42, time_ms: Date.now(), client: "192.0.2.10", name: "example.test", qtype: "A", transport: "udp",
  status: "success", rcode: "NoError", duration_ms: 2.5, cache: "fresh", upstream: "udp://192.0.2.53:53",
  cache_lookup: { outcome: 'fresh', reason: null }, cache_store: null, cache_scope: 'exact_ecs:192.0.2.0/24',
  upstream_relation: null,
  upstream_attempts: null,
  upstream_attempts_omitted: null,
  failure_stage: null,
  failure_reason: null,
  incoming_ecs: null, outgoing_ecs: "192.0.2.0/24", edns: true, dnssec_ok: false,
  checking_disabled: false, recursion_desired: true,
  answer: [{ name: "example.test", record_type: "A", ttl: 60, data: "192.0.2.1" }], answer_truncated: false,
};
const stats = { interval_seconds: 60, retention_seconds: 604800, samples: [], totals: { scope: 'persistent', epoch: 4, since_ms: Date.now(), metrics: status.metrics }, storage, process_scope: 'process', process_metrics: status.metrics, history_epoch: 5 };

describe("observability data math", () => {
  it("uses cache lookups and request timer counts as denominators", () => {
    expect(cacheHitRate(status.metrics?.counters)).toBe(30);
    expect(cacheHitRate({ cache_hits: 0, cache_misses: 0 })).toBeNull();
    expect(cacheHitRate({ cache_hits: 30, cache_misses: 70, cache_lookup_stale: 2, flight_joined: 8 })).toBe(40);
    expect(cacheBreakdown({ cache_hits: 30, cache_misses: 70, cache_lookup_stale: 2, flight_joined: 8 }))
      .toEqual({ lookups: 100, hits: 30, stale: 2, joined: 8, misses: 60 });
    expect(cacheHitRate({ cache_hits: 1, cache_misses: 2, cache_lookup_stale: 2, flight_joined: 2 })).toBe(100);
    expect(averageLatencyMillis(status.metrics?.request_latency)).toBe(2.5);
    expect(averageLatencyMillis({ count: 0, sum_micros: 0, buckets: [] })).toBeNull();
  });

  it("turns cumulative latency buckets into bounded bucket counts", () => {
    expect(histogramRows(status.metrics!.request_latency.buckets)).toEqual([
      { lowerMillis: 0, upperMillis: 1, count: 3 },
      { lowerMillis: 1, upperMillis: null, count: 7 },
    ]);
  });

  it("breaks trend lines on generation switches, missing intervals and stopped service", () => {
    const now = Date.now();
    const samples: HistorySample[] = [
      { timestamp_ms: now - 240_000, elapsed_seconds: 60, running: true, generation: 1, requests: 60, cache_hits: 30, blocked: 3 },
      { timestamp_ms: now - 180_000, elapsed_seconds: 60, running: true, generation: 1, requests: 120, cache_hits: 60, blocked: 6 },
      { timestamp_ms: now - 60_000, elapsed_seconds: 0, running: false, generation: 1, requests: 0, cache_hits: 0, blocked: 0 },
      { timestamp_ms: now, elapsed_seconds: 60, running: true, generation: 2, requests: 30, cache_hits: 10, blocked: 1 },
    ];
    const points = trendSeries(samples, "requests", 1, now);
    expect(points.map((point) => point.value)).toEqual([1, 2, null, 0.5]);
    expect(points.map((point) => point.breakBefore)).toEqual([true, false, true, true]);
    expect(isolatedPoints(points).map((point) => point.time)).toEqual([now]);
  });
  it('does not draw a positive-duration gap or connect across epochs', () => {
    const now = Date.now();
    const base = { timestamp_ms: now, elapsed_seconds: 60, running: true, generation: 1, requests: 60, cache_hits: 30, blocked: 0, history_epoch: 1, totals_epoch: 1, run_id: 'a' };
    const points = trendSeries([
      { ...base, timestamp_ms: now - 180000 },
      { ...base, timestamp_ms: now - 120000, gap: 'clock_jump' },
      { ...base, timestamp_ms: now - 60000 },
      { ...base, totals_epoch: 2 },
    ], 'requests', 1, now);
    expect(points.map((point) => point.value)).toEqual([1, null, 1, 1]);
    expect(points.map((point) => point.breakBefore)).toEqual([true, true, true, true]);
  });
});

describe("OverviewPage", () => {
  it("keeps one trend visible and opens the requested log scope without reloading stats", async () => {
    const api = fakeApi((path) => path === "status" ? status : stats);
    const open = vi.fn();
    render(<OverviewPage api={api} language="en" onOpenDns={() => {}} onOpenLogs={open} />);
    await screen.findByText("100");
    const series = (name: string) => screen.getByRole("button", { name }) as HTMLButtonElement;
    fireEvent.click(series("Queries"));
    fireEvent.click(series("Cache hits"));
    expect(series("Blocked").disabled).toBe(true);
    fireEvent.click(series("Queries"));
    expect(series("Blocked").disabled).toBe(false);
    expect(series("Cache hits").getAttribute("aria-pressed")).toBe("false");
    expect(api.request).toHaveBeenCalledTimes(2);
    fireEvent.click(series("View blocked queries"));
    expect(open).toHaveBeenLastCalledWith(true);
    fireEvent.click(series("View query log"));
    expect(open).toHaveBeenLastCalledWith(false);
  });

  it.each(['starting', 'stopping'] as const)('shows the %s phase before interpreting the runtime health sample', async (phase) => {
    const changing = { ...status, lifecycle_phase: phase, running: false, dns_health: { ...status.dns_health, ready: false } };
    render(<OverviewPage api={fakeApi((path) => path === 'status' ? changing : stats)} language="en" onOpenDns={() => {}} />);
    await waitFor(() => expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(`DNS is ${phase}`));
    expect(screen.getByText('Not ready')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });
  it('judges upstream health only from a polled window of upstream counters', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let operations = 100; let failures = 0;
      const api = fakeApi((path) => path === 'status'
        ? { ...status, metrics: { ...status.metrics, counters: { ...status.metrics!.counters, upstream_operations: operations, upstream_failures: failures } } }
        : stats);
      render(<OverviewPage api={api} language="en" onOpenDns={() => {}} />);
      await waitFor(() => expect(screen.getByText('DNS is running')).toBeTruthy());
      operations += 10; failures += 8;
      await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
      await waitFor(() => expect(screen.getByText('Upstreams not responding')).toBeTruthy());
      operations += 10;
      await act(async () => { await vi.advanceTimersByTimeAsync(70_000); });
      await waitFor(() => expect(screen.getByText('Running normally')).toBeTruthy());
    } finally { vi.useRealTimers(); }
  });
  it('names recursive resolution, not upstreams, when recursion is failing', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let operations = 100; let failures = 0;
      const api = fakeApi((path) => path === 'status'
        ? { ...status, resolution_mode: 'recursive', metrics: { ...status.metrics, counters: { ...status.metrics!.counters, upstream_operations: operations, upstream_failures: failures } } }
        : stats);
      render(<OverviewPage api={api} language="en" onOpenDns={() => {}} />);
      await waitFor(() => expect(screen.getByText('DNS is running')).toBeTruthy());
      operations += 10; failures += 8;
      await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
      await waitFor(() => expect(screen.getByText('Recursive resolution failing')).toBeTruthy());
      expect(screen.queryByText('Upstreams not responding')).toBeNull();
    } finally { vi.useRealTimers(); }
  });
  it('distinguishes a failed runtime from an ordinary stop while retaining cumulative totals', async () => {
    const failed = { ...status, running: false, dns_health: { ...status.dns_health, state: 'failed', ready: false, code: 'task_panic' } };
    const api = fakeApi((path) => path === 'status' ? failed : stats);
    render(<OverviewPage api={api} language="en" onOpenDns={() => {}} />);
    await waitFor(() => expect(screen.getByText('Stopped unexpectedly')).toBeTruthy());
    expect(screen.getByText('Not ready')).toBeTruthy();
    expect(screen.getByText('task_panic')).toBeTruthy();
    expect(screen.getByText('100')).toBeTruthy();
  });
  it('explains a startup failure with the occupied listener and the automatic retry', async () => {
    const error = 'DNS unavailable: bind DoH 0.0.0.0:443: Address in use (os error 98)';
    const failed = { ...status, running: false, last_error: error, dns_health: { ...status.dns_health, state: 'failed', ready: false, code: 'startup_failed' } };
    const view = render(<OverviewPage api={fakeApi((path) => path === 'status' ? failed : stats)} language="en" onOpenDns={() => {}} />);
    await waitFor(() => expect(screen.getByText('DNS is not running')).toBeTruthy());
    expect(screen.getByText('0.0.0.0:443 for DoH is used by another program.')).toBeTruthy();
    expect(screen.getByText(/Retrying automatically/)).toBeTruthy();
    expect(screen.getByText('Failed to start')).toBeTruthy();
    expect(screen.getByText(error)).toBeTruthy();
    view.unmount();
    const other = { ...failed, last_error: 'DNS unavailable: subscription_material_missing: DNS policy unavailable' };
    render(<OverviewPage api={fakeApi((path) => path === 'status' ? other : stats)} language="zh-CN" onOpenDns={() => {}} />);
    await waitFor(() => expect(screen.getByText('DNS 未运行')).toBeTruthy());
    expect(screen.queryByText(/被其他程序占用/)).toBeNull();
    expect(screen.getByText(/正在自动重试/)).toBeTruthy();
  });
  it('lists listeners that are being rebound while the others keep serving', async () => {
    const degraded = { ...status, dns_health: { ...status.dns_health, state: 'degraded', ready: false, code: 'listener_unavailable' }, listeners: [
      { kind: 'dns', address: '0.0.0.0:53', state: 'running', error: null },
      { kind: 'doh', address: '0.0.0.0:443', state: 'retrying', error: 'bind DoH 0.0.0.0:443: Address in use (os error 98)' },
    ] } as StatusView;
    render(<OverviewPage api={fakeApi((path) => path === 'status' ? degraded : stats)} language="en" onOpenDns={() => {}} />);
    await waitFor(() => expect(screen.getAllByText('Some listeners unavailable').length).toBeGreaterThan(0));
    expect(screen.getByText('These listeners are unavailable')).toBeTruthy();
    expect(screen.getByText(/0.0.0.0:443 for DoH is used by another program./)).toBeTruthy();
    expect(screen.getByText('bind DoH 0.0.0.0:443: Address in use (os error 98)')).toBeTruthy();
    expect(screen.queryByText(/0.0.0.0:53 for DNS/)).toBeNull();
    expect(screen.getByText('Degraded')).toBeTruthy();
  });
  it('shows the running resolution mode and recursion diagnostics without upstream diagnostics', async () => {
    const view = render(<OverviewPage api={fakeApi((path) => path === 'status' ? status : stats)} language="en" onOpenDns={() => {}} upstreamCount={2} />);
    await waitFor(() => expect(screen.getByText('Forwarding')).toBeTruthy());
    expect(screen.getByText('Upstreams')).toBeTruthy();
    expect(screen.queryByText('Recursive resolution diagnostics')).toBeNull();
    view.unmount();
    const recursion = { scope: 'recursion_generation', resolutions: { answered: 7, bogus: 1, failed: 0, negative: 2, shutdown: 0, started: 10 }, failures: { budget: 0, other: 0, referral: 0, timeout: 0 }, dnssec: { bogus: 1, indeterminate: 0, insecure: 6, secure: 3 }, ecs_scope: { absent: 4, not_sent: 5, scoped: 1 }, outbound: { inflight: 3, rate_wait_ms: 12, rate_waits: 2, refused_after_shutdown: 0, sent: 42 } };
    const recursive = { ...status, resolution_mode: 'recursive', diagnostics: { ...status.diagnostics, upstreams: null, recursion } } as StatusView;
    render(<OverviewPage api={fakeApi((path) => path === 'status' ? recursive : stats)} language="zh-CN" onOpenDns={() => {}} upstreamCount={2} />);
    await waitFor(() => expect(screen.getByText('递归（DNSSEC 验证）')).toBeTruthy());
    expect(screen.queryByText('上游')).toBeNull();
    expect(screen.getByText('递归解析诊断')).toBeTruthy();
    expect(screen.queryByText('上游请求诊断')).toBeNull();
  });
  it('shows no resolution mode while DNS is not running', async () => {
    const stopped = { ...status, running: false, resolution_mode: null, dns_health: { ...status.dns_health, state: 'stopped', ready: false } } as StatusView;
    render(<OverviewPage api={fakeApi((path) => path === 'status' ? stopped : stats)} language="en" onOpenDns={() => {}} />);
    await waitFor(() => expect(screen.getByText('Resolution mode')).toBeTruthy());
    expect(screen.getByText('Resolution mode').nextElementSibling?.textContent).toBe('—');
  });
  it('shows one hit rate that includes stale hits and coalesced queries, with the definition behind ⓘ', async () => {
    const totals = { ...stats, totals: { ...stats.totals, metrics: { ...status.metrics!, counters: { ...status.metrics!.counters, cache_lookup_stale: 1, flight_joined: 9 } } } };
    render(<OverviewPage api={fakeApi((path) => path === 'status' ? status : totals)} language="en" onOpenDns={() => {}} />);
    await waitFor(() => expect(screen.getByText("40.0%")).toBeTruthy());
    expect(screen.queryByText(/joined an identical query in progress without/)).toBeNull();
    expect(screen.getByText(/cache hit rate 40%/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'About “Cache hit rate”' }));
    expect(screen.getByRole('note').textContent).toContain('joining an identical query in progress');
  });
  it("renders cumulative metrics separately from time-window trend", async () => {
    const api = fakeApi((path) => path === "status" ? status : stats);
    const openDns = vi.fn();
    render(<OverviewPage api={api} language="en" onOpenDns={openDns} />);
    await waitFor(() => expect(screen.getByText("100")).toBeTruthy());
    expect(screen.getByText("30.0%")).toBeTruthy();
    expect(screen.getByText("Cache hit rate")).toBeTruthy();
    expect(screen.queryByText('Settings')).toBeNull();
    expect(screen.getByText("2.50 ms")).toBeTruthy();
    expect(screen.getAllByText("5").length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("radio", { name: "Last 7 days" }));
    expect(screen.getByRole("radio", { name: "Last 7 days" }).getAttribute("aria-checked")).toBe("true");
    expect(api.request).toHaveBeenCalledWith('stats', 'GET', undefined, undefined, { query: { range: '7d' } });
    fireEvent.click(screen.getByRole("button", { name: /Upstreams & listeners/ }));
    expect(openDns).toHaveBeenCalledOnce();
  });

  it("keeps the trend axis of the samples on screen until the new range arrives", async () => {
    let finish!: (value: unknown) => void;
    const now = Date.now();
    const sample = (ago: number): HistorySample => ({ timestamp_ms: now - ago, elapsed_seconds: 60, running: true, generation: 1, requests: 60, cache_hits: 30, blocked: 3 });
    const recent = { ...stats, samples: [sample(120_000), sample(60_000), sample(0)] };
    const request = vi.fn(async (path: string, _method?: string, _body?: unknown, _signal?: unknown, options?: { query?: { range: string } }) => {
      if (path === 'status') return status;
      return options?.query?.range === '7d' ? new Promise((resolve) => { finish = resolve; }) : recent;
    });
    render(<OverviewPage api={{ request } as unknown as ApiClient} language="en" onOpenDns={() => {}} />);
    const chart = () => screen.getByRole('group', { name: /^Queries, cache hits and blocks/ });
    await waitFor(() => expect(request).toHaveBeenCalledWith('stats', 'GET', undefined, undefined, { query: { range: '1h' } }));
    await waitFor(() => expect(chart().getAttribute('aria-label')).toContain('last hour'));
    fireEvent.click(screen.getByRole("radio", { name: "Last 7 days" }));
    await waitFor(() => expect(finish).toBeTypeOf('function'));
    expect(chart().getAttribute('aria-label')).toContain('last hour');
    await act(async () => { finish(recent); });
    expect(chart().getAttribute('aria-label')).toContain('last 168 hours');
  });

  it("retains last good status and offers refresh on a later read failure", async () => {
    let reads = 0;
    const api = fakeApi((path) => {
      if (path === "stats") return stats;
      reads += 1;
      if (reads > 1) throw new Error("offline");
      return status;
    });
    render(<OverviewPage api={api} language="en" onOpenDns={() => {}} />);
    await waitFor(() => expect(screen.getByText("100")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("unavailable right now"));
    expect(screen.getByText("100")).toBeTruthy();
  });
});

describe("LogsPage", () => {
  it('keeps a cursor history, resets it on filtering, and distinguishes stored totals from page sizes', async () => {
    const api = fakeApi((_, body) => {
      const { before_id } = body as { before_id: number | null };
      const id = (before_id ?? 4) - 1;
      return { page: { log_epoch: 3, storage, enabled: true, total: 1400, entries: [{ ...entry, id, name: id + '.test' }], next_cursor: id > 1 ? id : null } };
    });
    render(<LogsPage api={api} initialBlocked language="en" onOpenSettings={() => {}} />);
    await screen.findByText('3.test');
    expect(api.request).toHaveBeenCalledWith('query-log/list', 'POST', expect.objectContaining({ status: 'blocked' }));
    expect(screen.queryByText(/1,400/)).toBeNull();
    const click = (name: RegExp) => fireEvent.click(screen.getByRole('button', { name }));
    click(/Older queries/);
    await screen.findByText('2.test');
    click(/Older queries/);
    await screen.findByText('1.test');
    click(/Newer queries/);
    await screen.findByText('2.test');
    click(/Clear filters/);
    await screen.findByText('3.test');
    expect(screen.queryByRole('button', { name: 'Newer queries' })).toBeNull();
    expect(screen.getByText(/1,400 stored/)).toBeTruthy();
  });

  it('resets cursors for cache filters and ignores late pages while keeping current content', async () => {
    let finishOld!: (value: unknown) => void;
    const page = (entries: LogEntry[]) => ({ page: { log_epoch: 3, storage, enabled: true, total: 2, entries, next_cursor: 20 } });
    const api = fakeApi((_path, body) => {
      const input = body as { cache: string | null; before_id: number | null };
      if (input.before_id) return new Promise((resolve) => { finishOld = resolve; });
      return page([{ ...entry, name: input.cache === 'stale' ? 'stale.test' : 'fresh.test' }]);
    });
    const view = render(<LogsPage api={api} language="en" onOpenSettings={() => {}} />);
    await waitFor(() => expect(screen.getAllByText('fresh.test').length).toBeGreaterThan(0));
    fireEvent.click(screen.getByRole('button', { name: /Older queries/ }));
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'typed.test' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Stale hit' }));
    await waitFor(() => expect(screen.getAllByText('stale.test').length).toBeGreaterThan(0));
    expect(api.request).toHaveBeenLastCalledWith('query-log/list', 'POST', { search: 'typed.test', status: null, cache: 'stale', before_id: null, limit: 50 });
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    await waitFor(() => expect(api.request).toHaveBeenLastCalledWith('query-log/list', 'POST', { search: '', status: null, cache: null, before_id: null, limit: 50 }));
    expect((screen.getByRole('searchbox') as HTMLInputElement).value).toBe('');
    await act(async () => { finishOld(page([{ ...entry, name: 'late.test' }])); });
    expect(screen.queryByText('late.test')).toBeNull();
    fireEvent.click(screen.getAllByRole('button', { name: 'Query details' })[0]);
    expect(screen.getAllByText(/Only for requests from exactly 192.0.2.0\/24/).length).toBeGreaterThan(0);
    fireEvent.click(screen.getAllByRole('button', { name: 'Raw scope code' })[0]);
    expect(screen.getAllByRole('note').some((note) => note.textContent === 'exact_ecs:192.0.2.0/24')).toBe(true);
    expect(screen.queryByText('Record ID')).toBeNull();
    expect(screen.getAllByText('ECS & query flags').length).toBeGreaterThan(0);
    view.unmount();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByText('192.0.2.0/24')).toBeNull();
  });

  it("uses server filters/cursor, shows details in a card, and clears with the listed epoch", async () => {
    const requests: { path: string; body: unknown }[] = [];
    let entries = [entry];
    const api = fakeApi((path, body) => {
      requests.push({ path, body });
      if (path === "query-log/clear") { entries = []; return { removed: 1, epoch: 4 }; }
      const response: LogListResponse = { page: { log_epoch: 3, storage, enabled: true, total: entries.length, entries, next_cursor: entries.length ? 20 : null } };
      return response;
    });
    render(<LogsPage api={api} language="en" onOpenSettings={() => {}} />);
    await waitFor(() => expect(screen.getAllByText("example.test").length).toBeGreaterThan(0));
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: " example.test " } });
    fireEvent.click(screen.getByRole("button", { name: /^Result:/ }));
    fireEvent.click(screen.getByRole("option", { name: "Success" }));
    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    await waitFor(() => expect(requests.some((request) => request.path === "query-log/list"
      && (request.body as { search: string }).search === "example.test"
      && (request.body as { status: string }).status === "success")).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: /Older queries/ }));
    await waitFor(() => expect(requests.some((request) => (request.body as { before_id: number })?.before_id === 20)).toBe(true));
    const control = screen.getAllByRole("button", { name: "Query details" })[0];
    fireEvent.click(control);
    expect(control.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByRole("dialog", { name: "Query details" }).textContent).toContain("example.test 60 A 192.0.2.1");
    expect(screen.getAllByText("192.0.2.0/24").length).toBeGreaterThan(0);
    fireEvent.click(control);
    expect(control.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(screen.getByRole("button", { name: /Clear log/ }));
    fireEvent.click(screen.getByRole("button", { name: "Clear log" }));
    await waitFor(() => expect(requests.some((request) => request.path === "query-log/clear"
      && JSON.stringify(request.body) === JSON.stringify({ log_epoch: 3 }))).toBe(true));
    expect(screen.getByText("Query log cleared.")).toBeTruthy();
  });

  it("names the matched rule, its source and the block response of a blocked query", async () => {
    const blocked: LogEntry[] = [
      { ...entry, id: 3, name: "ads.example", status: "blocked", cache: "blocked", answer: [], block: { rule: "ads.example", source_id: "natsuki", response: "custom_ip" } },
      { ...entry, id: 2, name: "track.example", status: "blocked", cache: "blocked", answer: [], block: { rule: "track.example nxdomain", source_id: null, response: "nxdomain" } },
      { ...entry, id: 1, name: "older.example" },
    ];
    const api = fakeApi(() => ({ page: { log_epoch: 3, storage, enabled: true, total: 3, entries: blocked, next_cursor: null } }));
    const view = render(<LogsPage api={api} language="en" onOpenSettings={() => {}} sourceNames={{ natsuki: "Natsuki List" }} />);
    await waitFor(() => expect(screen.getAllByText("ads.example").length).toBeGreaterThan(0));
    const card = (index: number, label = "Query details") => {
      fireEvent.click(screen.getAllByRole("button", { name: label })[index]);
      return document.getElementById(`log-detail-${blocked[index].id}`)?.textContent ?? "";
    };
    const custom = card(0);
    expect(custom).toContain("Matching ruleads.example");
    expect(custom).toContain("Rule sourceNatsuki List");
    expect(custom).toContain("Block responseCustom IP");
    const local = card(1);
    expect(local).toContain("Rule sourceLocal rules");
    expect(local).toContain("Block responseNXDOMAIN");
    const older = card(2);
    expect(older).toContain("older.example");
    expect(older).not.toContain("Rule source");
    view.rerender(<LogsPage api={api} language="zh-CN" onOpenSettings={() => {}} sourceNames={{ natsuki: "Natsuki List" }} />);
    expect(card(1, "查询详情")).toContain("拦截方式域名不存在（NXDOMAIN）");
  });

  it("switches language without re-requesting or losing the older page and translates failures at render time", async () => {
    const api = fakeApi((_path, body) => {
      const before = (body as { before_id: number | null }).before_id;
      return { page: { log_epoch: 3, storage, enabled: true, total: 2, entries: [{ ...entry, name: before ? 'older.test' : 'latest.test' }], next_cursor: before ? null : 20 } };
    });
    const view = render(<LogsPage api={api} language="en" onOpenSettings={() => {}} />);
    await waitFor(() => expect(screen.getAllByText('latest.test').length).toBeGreaterThan(0));
    fireEvent.click(screen.getByRole('button', { name: /Older queries/ }));
    await waitFor(() => expect(screen.getAllByText('older.test').length).toBeGreaterThan(0));
    view.rerender(<LogsPage api={api} language="zh-CN" onOpenSettings={() => {}} />);
    expect(screen.getAllByText('older.test').length).toBeGreaterThan(0);
    expect(api.request).toHaveBeenCalledTimes(2);

    cleanup();
    const failing = fakeApi(() => { throw new ApiError(0, 'NETWORK', 'offline'); });
    const failed = render(<LogsPage api={failing} language="en" onOpenSettings={() => {}} />);
    await waitFor(() => expect(screen.getByRole('alert').textContent).toContain("Can't reach PariNS"));
    failed.rerender(<LogsPage api={failing} language="zh-CN" onOpenSettings={() => {}} />);
    expect(screen.getByRole('alert').textContent).toContain('无法连接 PariNS');
    expect(failing.request).toHaveBeenCalledTimes(1);
  });

  it("distinguishes disabled logs from an empty enabled page", async () => {
    const api = fakeApi(() => ({ page: { log_epoch: 3, storage, enabled: false, total: 1, entries: [entry], next_cursor: null } }));
    render(<LogsPage api={api} language="en" onOpenSettings={() => {}} />);
    await waitFor(() => expect(screen.getByText(/query log is off/)).toBeTruthy());
    expect(screen.getAllByText('example.test').length).toBeGreaterThan(0);
  });

  it.each([[0, 'NETWORK'], [200, 'BAD_RESPONSE'], [503, 'STORAGE_UNAVAILABLE']])("confirms an unknown clear (%s %s) from the log epoch without repeating it", async (status, code) => {
    let clearCalls = 0;
    let epoch = 3;
    const api = fakeApi((path) => {
      if (path === "query-log/clear") { clearCalls += 1; throw new ApiError(status as number, code as string, "Connection lost"); }
      return { page: { log_epoch: epoch, storage, enabled: true, total: 1, entries: [entry], next_cursor: null } };
    });
    render(<LogsPage api={api} language="en" onOpenSettings={() => {}} />);
    await waitFor(() => expect(screen.getByRole("button", { name: /Clear log/ })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: /Clear log/ }));
    expect(screen.getByText(/Deletes the saved query records/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Clear log" }));
    await waitFor(() => expect(screen.getByText("Confirming the result…")).toBeTruthy());
    expect((screen.getByRole('button', { name: 'Clear log…' }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.queryByRole('button', { name: 'Check result' })).toBeNull();
    epoch = 4;
    await waitFor(() => expect(screen.getByText('Query log cleared.')).toBeTruthy(), { timeout: 5000 });
    expect(clearCalls).toBe(1);
  });
});
