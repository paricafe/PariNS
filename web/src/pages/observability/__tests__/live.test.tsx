// @vitest-environment jsdom
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ApiClient } from "../../../session/client";
import { LogsPage } from "../LogsPage";
import { LiveLogClient, liveUrl, PING_MS, storedLiveInterval, type LiveHandlers } from "../live";
import { STORAGE_KEYS } from "../../../appearance/preferences";
import type { LogEntry, LogListResponse } from "../logs";
import { storage } from './fixtures';

class FakeSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  static instances: FakeSocket[] = [];
  readyState = 0;
  sent: Record<string, unknown>[] = [];
  closedBy: number | null = null;
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  onclose: ((event: { code: number }) => void) | null = null;
  constructor(readonly url: string) { FakeSocket.instances.push(this); }
  state: Record<string, unknown> = { type: 'state', log: 'ok', log_epoch: 3 };
  answerSubscribes = true;
  send(data: string) {
    const message = JSON.parse(data);
    this.sent.push(message);
    if (message.type === 'subscribe' && this.answerSubscribes) this.push({ ...this.state, type: 'subscribed' });
  }
  close(code = 1000) { this.readyState = 3; this.closedBy = code; }
  open() { this.readyState = 1; this.onopen?.(); }
  push(message: unknown) {
    if ((message as { type?: string }).type === 'state') this.state = message as Record<string, unknown>;
    this.onmessage?.({ data: JSON.stringify(message) });
  }
  serverClose(code: number) { this.readyState = 3; this.onclose?.({ code }); }
  ofType(type: string) { return this.sent.filter((message) => message.type === type); }
}
const latest = () => FakeSocket.instances[FakeSocket.instances.length - 1];

const BINDING = 'binding-secret-value';
const entry: LogEntry = {
  id: 42, time_ms: Date.now(), client: "192.0.2.10", name: "example.test", qtype: "A", transport: "udp",
  status: "success", rcode: "NoError", duration_ms: 2.5, cache: "fresh", upstream: "udp://192.0.2.53:53",
  cache_lookup: { outcome: 'fresh', reason: null }, cache_store: null, cache_scope: null, upstream_relation: null,
  upstream_attempts: null, upstream_attempts_omitted: null, failure_stage: null, failure_reason: null,
  incoming_ecs: null, outgoing_ecs: null, edns: true, dnssec_ok: false, checking_disabled: false, recursion_desired: true,
  answer: [{ name: "example.test", record_type: "A", ttl: 60, data: "192.0.2.1" }], answer_truncated: false,
};
const row = (id: number, name: string): LogEntry => ({ ...entry, id, name });

beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function showModal() { this.setAttribute("open", ""); };
  HTMLDialogElement.prototype.close = function close() { this.removeAttribute("open"); };
  Element.prototype.scrollIntoView = function scrollIntoView() {};
  window.scrollBy = () => {};
});
beforeEach(() => { FakeSocket.instances = []; vi.stubGlobal('WebSocket', FakeSocket); });
afterEach(() => { cleanup(); vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); setHidden(false); });

function setHidden(hidden: boolean) {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => hidden ? 'hidden' : 'visible' });
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });
}

function handlers(): LiveHandlers & { log: string[] } {
  const log: string[] = [];
  return { log, entries: vi.fn(), state: vi.fn(), status: (status) => { log.push(status); } };
}

describe('LiveLogClient', () => {
  it('authenticates with the first message and never puts the binding in the URL', () => {
    vi.useFakeTimers();
    const client = new LiveLogClient(() => BINDING, handlers(), { interval: 3, cursor: null, filter: { search: null, status: null, cache: null } });
    client.start({ interval: 3, cursor: 42, filter: { search: 'a', status: null, cache: null } });
    const socket = latest();
    expect(socket.url).toBe(`ws://${window.location.host}/api/query-log/live`);
    expect(socket.url).not.toContain(BINDING);
    socket.open();
    expect(socket.sent[0]).toEqual({ type: 'auth', binding: BINDING });
    expect(socket.sent[1]).toEqual({ type: 'subscribe', interval: 3, cursor: 42, filter: { search: 'a', status: null, cache: null } });
    expect(socket.sent[2]).toEqual({ type: 'refresh' });
    vi.advanceTimersByTime(PING_MS);
    expect(socket.ofType('ping')).toHaveLength(1);
    expect(liveUrl({ protocol: 'https:', host: 'dns.example:8443' })).toBe('wss://dns.example:8443/api/query-log/live');
    client.stop();
    expect(socket.closedBy).toBe(1000);
  });

  it('drops entries sent before the server answers a new subscription', () => {
    const events = handlers();
    const received: number[] = [];
    events.entries = (entries) => { received.push(...entries.map((e) => e.id)); };
    const client = new LiveLogClient(() => BINDING, events, { interval: 3, cursor: 40, filter: { search: null, status: null, cache: null } });
    client.start({ interval: 3, cursor: 40, filter: { search: null, status: null, cache: null } });
    const socket = latest();
    socket.open();
    socket.answerSubscribes = false;
    client.update({ interval: 3, cursor: 40, filter: { search: 'b.test', status: null, cache: null } });
    socket.push({ type: 'entries', entries: [row(43, 'a.test')], cursor: 43, more: false });
    expect(received).toEqual([]);
    socket.push({ type: 'state', log: 'ok', log_epoch: 3 });
    socket.push({ type: 'entries', entries: [row(60, 'a.test')], cursor: 60, more: false });
    expect(received).toEqual([]);
    socket.push({ type: 'subscribed', log: 'ok', log_epoch: 3 });
    socket.push({ type: 'entries', entries: [row(44, 'b.test')], cursor: 44, more: false });
    expect(received).toEqual([44]);
    socket.serverClose(1001);
    client.stop();
  });

  it('waits for every queued subscription acknowledgement before accepting entries', () => {
    const events = handlers();
    const subscription = { interval: 3 as const, cursor: 40, filter: { search: null, status: null, cache: null } };
    const client = new LiveLogClient(() => BINDING, events, subscription);
    client.start(subscription);
    const socket = latest();
    socket.open();
    socket.answerSubscribes = false;
    client.update({ ...subscription, filter: { ...subscription.filter, search: 'b.test' } });
    client.update({ ...subscription, filter: { ...subscription.filter, search: 'c.test' } });
    socket.push({ type: 'subscribed', log: 'ok', log_epoch: 3 });
    socket.push({ type: 'entries', entries: [row(60, 'b.test')], cursor: 60, more: false });
    expect(events.entries).not.toHaveBeenCalled();
    socket.push({ type: 'subscribed', log: 'ok', log_epoch: 3 });
    socket.push({ type: 'entries', entries: [row(50, 'c.test')], cursor: 50, more: false });
    expect(events.entries).toHaveBeenCalledWith([row(50, 'c.test')], false);
    client.stop();
  });

  it('reconnects with bounded backoff and stops on auth or limit closes', () => {
    vi.useFakeTimers();
    const events = handlers();
    const client = new LiveLogClient(() => BINDING, events, { interval: null, cursor: null, filter: { search: null, status: null, cache: null } });
    client.start({ interval: null, cursor: null, filter: { search: null, status: null, cache: null } });
    latest().open();
    expect(latest().ofType('refresh')).toHaveLength(0);
    latest().push({ type: 'entries', entries: [row(43, 'a.test')], cursor: 43, more: false });
    latest().serverClose(1001);
    expect(events.log.at(-1)).toBe('reconnecting');
    vi.advanceTimersByTime(999);
    expect(FakeSocket.instances).toHaveLength(1);
    vi.advanceTimersByTime(1);
    expect(FakeSocket.instances).toHaveLength(2);
    latest().answerSubscribes = false;
    latest().open();
    expect(latest().ofType('subscribe')[0]).toMatchObject({ cursor: 43 });
    latest().serverClose(1006);
    vi.advanceTimersByTime(1_999);
    expect(FakeSocket.instances).toHaveLength(2);
    vi.advanceTimersByTime(1);
    expect(FakeSocket.instances).toHaveLength(3);
    for (let attempt = 0; attempt < 8; attempt += 1) { latest().serverClose(1006); vi.advanceTimersByTime(30_000); }
    expect(FakeSocket.instances).toHaveLength(11);
    latest().serverClose(4401);
    expect(events.log.at(-1)).toBe('unauthorized');
    vi.advanceTimersByTime(60_000);
    expect(FakeSocket.instances).toHaveLength(11);
  });

  it('reconnects after a message it cannot read', () => {
    vi.useFakeTimers();
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const events = handlers();
    const client = new LiveLogClient(() => BINDING, events, { interval: 3, cursor: null, filter: { search: null, status: null, cache: null } });
    client.start({ interval: 3, cursor: null, filter: { search: null, status: null, cache: null } });
    latest().open();
    expect(events.log.at(-1)).toBe('open');
    latest().onmessage?.({ data: '{"type":"unknown"}' });
    expect(events.log.at(-1)).toBe('reconnecting');
    expect(latest().closedBy).toBe(1000);
    vi.advanceTimersByTime(1_000);
    expect(FakeSocket.instances).toHaveLength(2);
    latest().open();
    latest().onmessage?.({ data: 'not json' });
    expect(events.log.at(-1)).toBe('reconnecting');
  });

  it('does not connect without an in-memory binding', () => {
    const events = handlers();
    new LiveLogClient(() => null, events, { interval: 3, cursor: null, filter: { search: null, status: null, cache: null } })
      .start({ interval: 3, cursor: null, filter: { search: null, status: null, cache: null } });
    expect(FakeSocket.instances).toHaveLength(0);
    expect(events.log).toEqual(['stopped']);
  });
});

function page(entries: LogEntry[], epoch = 3, next: number | null = null): LogListResponse {
  return { page: { log_epoch: epoch, storage, enabled: true, total: entries.length, entries, next_cursor: next } };
}

function liveApi(list: (body: { before_id: number | null; status: string | null }) => LogListResponse) {
  return {
    currentBinding: BINDING,
    request: vi.fn(async (path: string, _method?: string, body?: unknown) => {
      if (path === 'query-log/list') return list(body as { before_id: number | null; status: string | null });
      throw new Error(`unexpected ${path}`);
    }),
  } as unknown as ApiClient & { request: ReturnType<typeof vi.fn> };
}

async function mount(list: Parameters<typeof liveApi>[0] = () => page([entry], 3, 20)) {
  const api = liveApi(list);
  render(<LogsPage api={api} language="en" onOpenSettings={() => {}} />);
  await waitFor(() => expect(screen.getAllByText('example.test').length).toBeGreaterThan(0));
  await waitFor(() => expect(FakeSocket.instances.length).toBeGreaterThan(0));
  const socket = latest();
  act(() => { socket.open(); socket.push({ type: 'state', log: 'ok', log_epoch: 3 }); });
  return { api, socket };
}
const tableRow = (name: string) => [...document.querySelectorAll('tr.log-row')].find((row) => row.querySelector('.log-name')?.textContent === name) as HTMLTableRowElement;
const detailButton = (name: string) => tableRow(name).querySelector('.log-detail-button') as HTMLButtonElement;
const card = () => screen.queryByRole('dialog', { name: 'Query details' });
const wait = (ms: number) => act(() => new Promise((resolve) => setTimeout(resolve, ms)));

describe('LogsPage refresh interval', () => {
  afterEach(() => localStorage.clear());

  it('starts in manual mode without a connection and remembers the chosen interval', async () => {
    const api = liveApi(() => page([entry], 3, 20));
    const view = render(<LogsPage api={api} language="en" onOpenSettings={() => {}} />);
    await waitFor(() => expect(screen.getAllByText('example.test').length).toBeGreaterThan(0));
    expect(screen.getByRole('radio', { name: 'Manual' }).getAttribute('aria-checked')).toBe('true');
    expect(FakeSocket.instances).toHaveLength(0);
    fireEvent.click(screen.getByRole('radio', { name: '5 s' }));
    expect(localStorage.getItem(STORAGE_KEYS.logRefresh)).toBe('5');
    view.unmount();
    render(<LogsPage api={api} language="en" onOpenSettings={() => {}} />);
    await waitFor(() => expect(screen.getByRole('radio', { name: '5 s' }).getAttribute('aria-checked')).toBe('true'));
    fireEvent.click(screen.getByRole('radio', { name: 'Manual' }));
    expect(localStorage.getItem(STORAGE_KEYS.logRefresh)).toBeNull();
  });

  it('falls back to manual for unreadable storage or an unknown stored value', () => {
    localStorage.setItem(STORAGE_KEYS.logRefresh, '7');
    expect(storedLiveInterval()).toBeNull();
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('blocked'); });
    expect(storedLiveInterval()).toBeNull();
  });
});

describe('LogsPage live updates', () => {
  beforeEach(() => localStorage.setItem(STORAGE_KEYS.logRefresh, '3'));
  afterEach(() => localStorage.clear());

  it.each(['search', 'cache'] as const)('fences old live rows when changing the %s filter, including a failed list request', async (kind) => {
    const { api, socket } = await mount();
    fireEvent.click(detailButton('example.test'));
    act(() => socket.push({ type: 'entries', entries: [row(43, 'buffered.test')], cursor: 43, more: false }));
    expect(screen.getByRole('button', { name: '1 new query' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    let reject!: (reason: Error) => void;
    api.request.mockImplementationOnce(() => new Promise((_resolve, fail) => { reject = fail; }));
    socket.answerSubscribes = false;
    if (kind === 'search') {
      fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'new.test' } });
      fireEvent.click(screen.getByRole('button', { name: 'Filter' }));
    } else fireEvent.click(screen.getByRole('radio', { name: 'Stale hit' }));
    expect(socket.ofType('subscribe').at(-1)).toMatchObject({ cursor: null, filter: kind === 'search' ? { search: 'new.test' } : { cache: 'stale' } });
    expect(screen.queryByRole('button', { name: /new queries/ })).toBeNull();
    act(() => socket.push({ type: 'entries', entries: [row(44, 'old-filter.test')], cursor: 44, more: false }));
    await act(async () => reject(new Error('List failed')));
    expect(screen.getByRole('alert').textContent).toBe('List failed');
    act(() => {
      socket.push({ type: 'subscribed', log: 'ok', log_epoch: 3 });
      socket.push({ type: 'entries', entries: [row(45, 'too-early.test')], cursor: 45, more: false });
    });
    expect(tableRow('old-filter.test')).toBeUndefined();
    expect(tableRow('too-early.test')).toBeUndefined();
    expect(screen.queryByRole('button', { name: /new queries/ })).toBeNull();
    api.request.mockResolvedValueOnce(page([row(46, 'new.test')]));
    socket.answerSubscribes = true;
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(tableRow('new.test')).toBeTruthy());
  });

  it('shows waiting rows and advances the timestamp when live manual refresh returns an empty batch', async () => {
    const { api, socket } = await mount();
    fireEvent.click(detailButton('example.test'));
    const status = screen.getAllByRole('status')[0];
    const previous = status.textContent;
    act(() => socket.push({ type: 'entries', entries: [row(43, 'waiting.test')], cursor: 43, more: false }));
    expect(tableRow('waiting.test')).toBeUndefined();
    vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 10_000);
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    act(() => socket.push({ type: 'entries', entries: [], cursor: 43, more: false }));
    expect(tableRow('waiting.test')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /new queries/ })).toBeNull();
    expect(status.textContent).not.toBe(previous);
    expect(api.request).toHaveBeenCalledTimes(1);
  });

  it('reloads the current filter after a clear that finishes after a filter change', async () => {
    const { api, socket } = await mount();
    let finish!: (value: object) => void;
    api.request.mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }));
    fireEvent.click(screen.getByRole('button', { name: 'Clear log…' }));
    const confirm = screen.getByRole('dialog').querySelector<HTMLButtonElement>('.destructive')!;
    fireEvent.click(confirm);
    expect(api.request).toHaveBeenLastCalledWith('query-log/clear', 'POST', { log_epoch: 3 });
    fireEvent.click(screen.getByRole('radio', { name: 'Stale hit' }));
    await waitFor(() => expect(tableRow('example.test')).toBeTruthy());
    api.request.mockResolvedValueOnce(page([], 4));
    socket.state = { type: 'state', log: 'ok', log_epoch: 4 };
    await act(async () => finish({}));
    expect(api.request).toHaveBeenLastCalledWith('query-log/list', 'POST', expect.objectContaining({ cache: 'stale', before_id: null }));
    expect(tableRow('example.test')).toBeUndefined();
  });

  it('subscribes with the stored 3 s interval, resubscribes on change and inserts batches at the head', async () => {
    const { api, socket } = await mount();
    expect(socket.sent[0]).toEqual({ type: 'auth', binding: BINDING });
    expect(socket.ofType('subscribe')[0]).toEqual({ type: 'subscribe', interval: 3, cursor: 42, filter: { search: null, status: null, cache: null } });
    expect(screen.getByRole('radio', { name: '3 s' }).getAttribute('aria-checked')).toBe('true');
    fireEvent.click(screen.getByRole('radio', { name: '1 s' }));
    expect(socket.ofType('subscribe').at(-1)).toMatchObject({ interval: 1, cursor: 42 });

    act(() => socket.push({ type: 'entries', entries: [row(44, 'b.test'), row(43, 'a.test')], cursor: 44, more: false }));
    expect(tableRow('b.test').hasAttribute('data-enter')).toBe(true);
    expect(tableRow('example.test').hasAttribute('data-enter')).toBe(false);
    const names = [...document.querySelectorAll('tr.log-row .log-name')].map((node) => node.textContent);
    expect(names).toEqual(['b.test', 'a.test', 'example.test']);
    expect(api.request).toHaveBeenCalledTimes(1);
  });

  it('closes the connection in manual mode and refreshes through the list', async () => {
    let entries = [entry];
    const { api, socket } = await mount(() => page(entries, 3, 20));
    fireEvent.click(screen.getByRole('radio', { name: 'Manual' }));
    expect(socket.closedBy).toBe(1000);
    entries = [row(43, 'manual.test'), entry];
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(screen.getAllByText('manual.test').length).toBeGreaterThan(0));
    expect(api.request).toHaveBeenCalledTimes(2);
    expect(FakeSocket.instances).toHaveLength(1);
    fireEvent.click(screen.getByRole('radio', { name: '3 s' }));
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it('anchors the adjacent newer page even after live inserts make the first page longer than 50', async () => {
    const first = Array.from({ length: 50 }, (_, i) => row(100 - i, i ? i + '.test' : 'example.test'));
    const { api, socket } = await mount(({ before_id }) => before_id === null
      ? page(first, 3, 51)
      : before_id === 51 ? page([row(50, 'older.test')]) : page([row(101, 'live.test'), ...first], 3, 51));
    act(() => socket.push({ type: 'entries', entries: [row(101, 'live.test')], cursor: 101, more: false }));
    fireEvent.click(screen.getByRole('button', { name: /Older queries/ }));
    await screen.findByText('older.test');
    fireEvent.click(screen.getByRole('button', { name: 'Newer queries' }));
    await screen.findByText('49.test');
    expect(api.request).toHaveBeenLastCalledWith('query-log/list', 'POST', expect.objectContaining({ before_id: 102, limit: 51 }));
    fireEvent.click(screen.getByRole('button', { name: 'Latest queries' }));
    await screen.findByText('example.test');
    expect(api.request).toHaveBeenLastCalledWith('query-log/list', 'POST', expect.objectContaining({ before_id: null, limit: 50 }));
  });

  it('pauses while a detail card is open and shows a pill that inserts on click', async () => {
    const { socket } = await mount();
    fireEvent.pointerEnter(detailButton('example.test'), { pointerType: 'mouse' });
    await waitFor(() => expect(detailButton('example.test').getAttribute('aria-expanded')).toBe('true'));
    act(() => socket.push({ type: 'entries', entries: [row(44, 'b.test'), row(43, 'a.test')], cursor: 44, more: false }));
    expect(screen.queryByText('b.test')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '2 new queries' }));
    expect(screen.getAllByText('b.test').length).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: /new queries/ })).toBeNull();
  });

  it('pauses under a filter and on older pages; the pill returns to the head', async () => {
    const { api, socket } = await mount((body) => body.before_id ? page([row(10, 'older.test')], 3) : page([entry], 3, 20));
    fireEvent.click(screen.getByRole('button', { name: /Older queries/ }));
    await waitFor(() => expect(screen.getAllByText('older.test').length).toBeGreaterThan(0));
    act(() => socket.push({ type: 'entries', entries: [row(43, 'a.test')], cursor: 43, more: false }));
    expect(screen.queryByText('a.test')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '1 new query' }));
    await waitFor(() => expect(screen.getAllByText('example.test').length).toBeGreaterThan(0));
    expect(api.request).toHaveBeenLastCalledWith('query-log/list', 'POST', expect.objectContaining({ before_id: null }));

    fireEvent.click(screen.getByRole('radio', { name: 'Stale hit' }));
    await waitFor(() => expect(socket.ofType('subscribe').at(-1)).toMatchObject({ filter: { search: null, status: null, cache: 'stale' } }));
    expect(screen.getByText('Filter active; new queries pause auto-insert.')).toBeTruthy();
    act(() => socket.push({ type: 'entries', entries: [row(45, 'stale.test')], cursor: 45, more: false }));
    expect(screen.queryByText('stale.test')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '1 new query' }));
    expect(screen.getAllByText('stale.test').length).toBeGreaterThan(0);
  });

  it('closes while the tab is hidden and catches up as soon as it is visible', async () => {
    const { socket } = await mount();
    act(() => { setHidden(true); document.dispatchEvent(new Event('visibilitychange')); });
    expect(socket.closedBy).toBe(1000);
    expect(FakeSocket.instances).toHaveLength(1);
    act(() => { setHidden(false); document.dispatchEvent(new Event('visibilitychange')); });
    const next = latest();
    expect(next).not.toBe(socket);
    act(() => next.open());
    expect(next.sent.map((message) => message.type)).toEqual(['auth', 'subscribe', 'refresh']);
    expect(next.sent[1]).toMatchObject({ cursor: 42 });
  });

  it('resets the list when the log epoch changes', async () => {
    let epoch = 3;
    const { api, socket } = await mount(() => epoch === 3 ? page([entry], 3) : page([row(1, 'after-clear.test')], 4));
    epoch = 4;
    act(() => socket.push({ type: 'state', log: 'ok', log_epoch: 4 }));
    await waitFor(() => expect(screen.getAllByText('after-clear.test').length).toBeGreaterThan(0));
    expect(screen.queryByText('example.test')).toBeNull();
    expect(api.request).toHaveBeenCalledTimes(2);
    await waitFor(() => expect(socket.ofType('subscribe').at(-1)).toMatchObject({ cursor: 1 }));
  });

  it('stops on an auth close and lets an ordinary request report the session', async () => {
    const { api, socket } = await mount();
    act(() => socket.serverClose(4403));
    await waitFor(() => expect(api.request).toHaveBeenCalledTimes(2));
    expect(screen.getByText(/Live updates stopped/)).toBeTruthy();
    expect(FakeSocket.instances).toHaveLength(1);
  });
});

describe('LogsPage detail card', () => {
  beforeEach(() => localStorage.setItem(STORAGE_KEYS.logRefresh, '3'));
  afterEach(() => localStorage.clear());

  it('steps through slowest-first results while holding live queries, then searches from the selected row', async () => {
    const { api, socket } = await mount(() => page([entry, { ...row(41, 'slow.test'), duration_ms: 53 }]));
    const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
    click('Slowest on page first');
    expect(document.querySelector('.log-row .log-name')?.textContent).toBe('slow.test');
    act(() => socket.push({ type: 'entries', entries: [row(43, 'later.test')], cursor: 43, more: false }));
    expect(tableRow('later.test')).toBeUndefined();
    fireEvent.click(detailButton('slow.test'));
    click('Next query');
    expect(card()?.textContent).toContain('example.test');
    fireEvent.keyDown(card()!, { key: 'ArrowLeft' });
    expect(card()?.textContent).toContain('slow.test');
    click('Filter by name');
    await waitFor(() => expect(card()).toBeNull());
    expect(api.request).toHaveBeenLastCalledWith('query-log/list', 'POST', expect.objectContaining({ search: 'slow.test', before_id: null }));
    expect(document.activeElement).toBe(screen.getByRole('searchbox'));
  });

  it('opens on hover after a delay, stays while the pointer is inside, and closes after leaving', async () => {
    const { socket } = await mount(() => page([entry, row(41, 'second.test')]));
    act(() => socket.push({ type: 'entries', entries: [], cursor: 42, more: false }));
    const button = detailButton('example.test');
    expect(button.getAttribute('aria-haspopup')).toBe('dialog');
    fireEvent.pointerEnter(button, { pointerType: 'mouse' });
    expect(card()).toBeNull();
    await waitFor(() => expect(card()).toBeTruthy());
    expect(button.getAttribute('aria-expanded')).toBe('true');
    expect(button.getAttribute('aria-controls')).toBe(card()!.id);
    expect(card()!.textContent).toContain('example.test 60 A 192.0.2.1');
    fireEvent.pointerLeave(button, { pointerType: 'mouse' });
    fireEvent.pointerEnter(card()!, { pointerType: 'mouse' });
    await wait(200);
    expect(card()).toBeTruthy();
    fireEvent.pointerLeave(card()!, { pointerType: 'mouse' });
    fireEvent.pointerEnter(detailButton('second.test'), { pointerType: 'mouse' });
    await waitFor(() => expect(detailButton('second.test').getAttribute('aria-expanded')).toBe('true'));
    expect(button.getAttribute('aria-expanded')).toBe('false');
    await waitFor(() => expect(screen.getAllByRole('dialog', { name: 'Query details' })).toHaveLength(1));
    fireEvent.pointerLeave(detailButton('second.test'), { pointerType: 'mouse' });
    await waitFor(() => expect(card()).toBeNull());
  });

  it('pins on click, closes on a second click or outside press, and ignores touch hover', async () => {
    await mount();
    const button = detailButton('example.test');
    fireEvent.pointerEnter(button, { pointerType: 'touch' });
    await wait(200);
    expect(card()).toBeNull();
    fireEvent.click(button, { detail: 1 });
    expect(card()).toBeTruthy();
    fireEvent.pointerLeave(button, { pointerType: 'mouse' });
    await wait(200);
    expect(card()).toBeTruthy();
    fireEvent.click(button, { detail: 1 });
    await waitFor(() => expect(card()).toBeNull());
    fireEvent.click(button, { detail: 1 });
    expect(card()).toBeTruthy();
    fireEvent.pointerDown(document.body);
    await waitFor(() => expect(card()).toBeNull());
  });

  it('moves focus into a keyboard-opened card and returns it to the button on Escape', async () => {
    await mount();
    const button = detailButton('example.test');
    button.focus();
    fireEvent.click(button, { detail: 0 });
    expect(card()!.contains(document.activeElement)).toBe(true);
    expect(document.activeElement).not.toBe(button);
    fireEvent.keyDown(card()!, { key: 'Escape' });
    await waitFor(() => expect(card()).toBeNull());
    expect(document.activeElement).toBe(button);
    expect(button.getAttribute('aria-expanded')).toBe('false');
  });

  it('closes on Escape without taking focus from an unrelated control', async () => {
    await mount();
    fireEvent.click(detailButton('example.test'), { detail: 1 });
    const search = screen.getByRole('searchbox');
    search.focus();
    fireEvent.keyDown(search, { key: 'Escape' });
    await waitFor(() => expect(detailButton('example.test').getAttribute('aria-expanded')).toBe('false'));
    expect(document.activeElement).toBe(search);
  });

  it('closes when its record leaves the list', async () => {
    let entries = [entry];
    await mount(() => page(entries, 3));
    fireEvent.click(detailButton('example.test'), { detail: 1 });
    expect(card()).toBeTruthy();
    entries = [row(50, 'replaced.test')];
    fireEvent.click(screen.getByRole('button', { name: 'Filter' }));
    await waitFor(() => expect(screen.getAllByText('replaced.test').length).toBeGreaterThan(0));
    await waitFor(() => expect(card()).toBeNull());
  });
});
