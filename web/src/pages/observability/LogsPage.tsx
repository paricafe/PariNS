import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type KeyboardEvent, type MouseEvent, type PointerEvent } from "react";
import { AnimatePresence, useReducedMotion } from "motion/react";
import { StaleRequest, type ApiClient } from "../../session/client";
import { formatDate, formatNumber, presentIssue, translate, type Language } from "../../i18n";
import { toConfigIssue, type ConfigIssue } from "../../config/context";
import { pathLabel, statusLabel, type CacheFilter, type LogEntry, type LogFilter, type LogListResponse } from "./logs";
import { LiveLogClient, saveLiveInterval, storedLiveInterval, type LiveInterval, type LiveLogState, type LiveStatus, type LiveSubscription } from "./live";
import "./logs.css";
import { Drawer } from '../../components/beui';
import { isUnknownStorageMutation } from './storage';
import { LogDetail } from './LogDetail';
import { ArrowDownWideNarrow, ArrowLeft, ArrowRight, ArrowUpToLine, ChevronDown, ChevronRight, ChevronUp, CloudOff, Inbox, RefreshCw, Search, Settings2, Trash2, X } from 'lucide-react';
import { Select } from '../../components/Popover';
import { Segmented } from '../../components/Segmented';
import { DetailPopover } from './DetailPopover';
import { useAutoConfirm } from '../../components/useAutoConfirm';

export interface LogsPageProps {
  api: ApiClient;
  language: Language;
  onOpenSettings: () => void;
  initialBlocked?: boolean;
  sourceNames?: Readonly<Record<string, string>>;
}

const PAGE_SIZE = 50;
const MAX_ROWS = 200;
const MAX_PAGE_SIZE = 100;
const HOVER_DELAY_MS = 150;
const detailId = (id: number) => `log-detail-${id}`;
const intervals = ['manual', '1', '3', '5', '10'] as const;

interface LogCursor { before: number; limit: number }

// Live inserts can grow the head beyond the API page size. Anchor each slice before leaving it.
function headCursors(entries: readonly LogEntry[]): LogCursor[] {
  const cursors: LogCursor[] = [];
  for (let end = entries.length; end > 0; end -= MAX_PAGE_SIZE) {
    const start = Math.max(0, end - MAX_PAGE_SIZE);
    cursors.unshift({ before: entries[start].id + 1, limit: end - start });
  }
  return cursors;
}

interface Pending { entries: LogEntry[]; count: number; overflow: boolean; more: boolean }
const noPending: Pending = { entries: [], count: 0, overflow: false, more: false };
interface Detail { id: number; pinned: boolean; anchor: HTMLButtonElement; keyboard: boolean }

const isFiltered = (filter: LogFilter) => filter.search !== '' || filter.status !== null || filter.cache !== null;
const liveFilter = (filter: LogFilter) => ({ search: filter.search || null, status: filter.status, cache: filter.cache });
const newest = (entries: readonly LogEntry[]) => entries.reduce((max, entry) => Math.max(max, entry.id), 0);

export function LogsPage({ api, language, onOpenSettings, initialBlocked = false, sourceNames = {} }: LogsPageProps) {
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState(initialBlocked ? "blocked" : "");
  const [applied, setApplied] = useState<LogFilter>({ search: "", status: statusFilter || null, cache: null });
  const appliedRef = useRef<LogFilter>(applied);
  const [result, setResult] = useState<LogListResponse | null>(null);
  const [cursors, setCursors] = useState<LogCursor[]>([]);
  const atHead = cursors.length === 0;
  const [slowest, setSlowest] = useState(false);
  const searchBox = useRef<HTMLInputElement>(null);
  const [updated, setUpdated] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [failure, setFailure] = useState<ConfigIssue | null>(null);
  const [notice, setNotice] = useState("");
  const [confirmation, setConfirmation] = useState<{ epoch: number } | null>(null);
  const [unknownEpoch, setUnknownEpoch] = useState<number | null>(null);
  const [clearing, setClearing] = useState(false);
  const requestId = useRef(0);
  const [interval, setLiveInterval] = useState<LiveInterval>(storedLiveInterval);
  const [hidden, setHidden] = useState(() => document.visibilityState === "hidden");
  const [suspended, setSuspended] = useState(false);
  const [liveStatus, setLiveStatus] = useState<LiveStatus>('stopped');
  const [liveStopped, setLiveStopped] = useState(false);
  const [liveLog, setLiveLog] = useState<LiveLogState | null>(null);
  const [pending, setPending] = useState<Pending>(noPending);
  const [enterAfter, setEnterAfter] = useState(Infinity);
  const [detail, setDetail] = useState<Detail | null>(null);
  const client = useRef<LiveLogClient | null>(null);
  const refreshRequested = useRef(false);
  const filterPending = useRef(false);
  const known = useRef(0);
  const epoch = useRef<number | null>(null);
  const hoverTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const listTop = useRef<HTMLDivElement>(null);
  const reducedMotion = useReducedMotion();

  const page = filterPending.current ? null : result?.page ?? null;
  const entries = useMemo(() => {
    const rows = page?.entries ?? [];
    return slowest ? [...rows].sort((a, b) => b.duration_ms - a.duration_ms) : rows;
  }, [page, slowest]);
  const detailIndex = detail ? entries.findIndex((entry) => entry.id === detail.id) : -1;
  const detailEntry = entries[detailIndex];
  const openId = detailEntry && detail?.anchor.isConnected ? detailEntry.id : null;
  const paused = openId !== null || !atHead || slowest || isFiltered(applied);
  const view = useRef({ atHead, paused, pending, interval, top: 0 });
  view.current = { atHead, paused, pending, interval, top: newest(entries) };

  const subscription = useCallback((): LiveSubscription => ({
    interval: view.current.interval, cursor: known.current || null, filter: liveFilter(appliedRef.current),
  }), []);

  const load = useCallback(async (before: number | null, filter: LogFilter, history: LogCursor[] = []) => {
    const owner = ++requestId.current;
    setLoading(true);
    setFailure(null);
    try {
      const next = await api.request<LogListResponse>("query-log/list", "POST", { ...filter, before_id: before, limit: history.at(-1)?.limit ?? PAGE_SIZE });
      if (owner === requestId.current) {
        setResult(next); setUpdated(Date.now()); setCursors(history); setEnterAfter(Infinity); setLiveLog(null);
        epoch.current = next.page.log_epoch;
        if (before === null) {
          filterPending.current = false;
          known.current = newest(next.page.entries);
          setPending(noPending);
          client.current?.update(subscription());
        }
        return true;
      }
    } catch (error) {
      if (owner === requestId.current && !(error instanceof StaleRequest)) setFailure(toConfigIssue(error));
    } finally {
      if (owner === requestId.current) setLoading(false);
    }
  }, [api, subscription]);

  const insert = useCallback((incoming: readonly LogEntry[]) => {
    setEnterAfter(view.current.top);
    setResult((previous) => {
      if (!previous) return previous;
      const top = newest(previous.page.entries);
      const fresh = incoming.filter((entry) => entry.id > top).sort((a, b) => b.id - a.id);
      if (!fresh.length) return previous;
      let list = [...fresh, ...previous.page.entries];
      let cursor = previous.page.next_cursor;
      if (list.length > MAX_ROWS) { list = list.slice(0, MAX_ROWS); cursor = list[list.length - 1].id; }
      return { ...previous, page: { ...previous.page, entries: list, total: previous.page.total + fresh.length, next_cursor: cursor } };
    });
    setPending(noPending);
    setUpdated(Date.now());
  }, []);

  const showPending = useCallback(() => {
    const { atHead: head, pending: waiting } = view.current;
    if (head && !waiting.overflow) insert(waiting.entries);
    else void load(null, appliedRef.current);
  }, [insert, load]);

  useEffect(() => {
    const live = new LiveLogClient(() => api.currentBinding, {
      entries(incoming, more) {
        if (filterPending.current) return;
        const forced = refreshRequested.current;
        refreshRequested.current = false;
        const fresh = incoming.filter((entry) => entry.id > known.current).sort((a, b) => b.id - a.id);
        const { atHead: head, paused: hold, pending: waiting } = view.current;
        if (!fresh.length && !more && !(forced && head)) return;
        known.current = Math.max(known.current, newest(fresh));
        if (head && (forced || !hold)) {
          if (more || waiting.overflow) void load(null, appliedRef.current);
          else insert([...fresh, ...waiting.entries]);
          return;
        }
        setPending((current) => {
          const count = current.count + fresh.length;
          return { entries: [...fresh, ...current.entries].slice(0, PAGE_SIZE), count, overflow: current.overflow || more || count > PAGE_SIZE, more: current.more || more };
        });
      },
      state(state) {
        if (filterPending.current) return;
        setLiveLog(state);
        if (epoch.current !== null && state.log_epoch !== epoch.current) {
          epoch.current = state.log_epoch;
          known.current = 0;
          setDetail(null);
          setPending(noPending);
          void load(null, appliedRef.current);
        }
      },
      status(status) {
        if (status !== 'open') refreshRequested.current = false;
        setLiveStatus(status);
        if (status === 'unauthorized') {
          setSuspended(true); setLiveStopped(true);
          void load(null, appliedRef.current);
        }
        if (status === 'open') setLiveStopped(false);
      },
    }, subscription());
    client.current = live;
    return () => { client.current = null; live.stop(); };
  }, [api, insert, load, subscription]);

  const ready = result !== null;
  useEffect(() => {
    const live = client.current;
    if (!live) return;
    if (!ready || hidden || suspended || interval === null) live.stop();
    else live.start(subscription());
  }, [ready, hidden, suspended, interval, subscription]);

  const loaded = useRef(false);
  loaded.current = ready;
  useEffect(() => {
    if (document.visibilityState !== "hidden") void load(null, appliedRef.current);
    const onVisible = () => {
      const isHidden = document.visibilityState === "hidden";
      setHidden(isHidden);
      if (!isHidden && !loaded.current) void load(null, appliedRef.current);
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => { requestId.current += 1; document.removeEventListener("visibilitychange", onVisible); };
  }, [load]);
  useEffect(() => {
    if (unknownEpoch !== null && result && result.page.log_epoch > unknownEpoch) {
      setUnknownEpoch(null); setFailure(null); setNotice('app.logsCleared');
    }
  }, [unknownEpoch, result]);
  const clearCheck = useAutoConfirm(unknownEpoch !== null, async () => {
    const next = await api.request<LogListResponse>("query-log/list", "POST", { ...appliedRef.current, before_id: null, limit: PAGE_SIZE });
    return unknownEpoch !== null && next.page.log_epoch > unknownEpoch ? true : undefined;
  }, () => { void load(null, appliedRef.current); });
  useEffect(() => {
    if (!paused && pending.count) showPending();
  }, [paused, pending.count, showPending]);
  useEffect(() => () => { if (hoverTimer.current) clearTimeout(hoverTimer.current); }, []);
  useEffect(() => { if (detail && openId === null) setDetail(null); }, [detail, openId]);
  useEffect(() => {
    if (!detail) return;
    const anchor = detail.anchor;
    const owned = (node: Node | null) => !!node && (anchor.contains(node) || !!document.getElementById(detailId(detail.id))?.contains(node));
    const down = (event: globalThis.PointerEvent) => {
      if (owned(event.target as Node)) return;
      closeDetail(owned(document.activeElement) && !anchor.contains(document.activeElement));
    };
    const key = (event: globalThis.KeyboardEvent) => {
      if (anchor === document.activeElement && detail.pinned && (event.key === 'ArrowLeft' || event.key === 'ArrowRight')) {
        event.preventDefault();
        stepDetail(event.key === 'ArrowLeft' ? -1 : 1);
        return;
      }
      if (event.key !== 'Escape') return;
      if (owned(document.activeElement)) { event.preventDefault(); closeDetail(true); } else closeDetail(false);
    };
    document.addEventListener('pointerdown', down);
    document.addEventListener('keydown', key);
    return () => { document.removeEventListener('pointerdown', down); document.removeEventListener('keydown', key); };
  }, [detail, entries]);

  function cancelTimer() {
    if (hoverTimer.current) { clearTimeout(hoverTimer.current); hoverTimer.current = null; }
  }
  function closeDetail(refocus: boolean) {
    cancelTimer();
    if (refocus) detail?.anchor.focus();
    setDetail(null);
  }
  function hoverClose(event: PointerEvent) {
    if (event.pointerType !== 'mouse') return;
    cancelTimer();
    hoverTimer.current = setTimeout(() => {
      hoverTimer.current = null;
      setDetail((current) => current?.pinned ? current : null);
    }, HOVER_DELAY_MS);
  }
  function detailEvents(id: number) {
    return {
      onPointerEnter: (event: PointerEvent<HTMLButtonElement>) => {
        if (event.pointerType !== 'mouse') return;
        cancelTimer();
        const anchor = event.currentTarget;
        hoverTimer.current = setTimeout(() => {
          hoverTimer.current = null;
          setDetail((current) => current?.pinned || current?.id === id ? current : { id, pinned: false, anchor, keyboard: false });
        }, HOVER_DELAY_MS);
      },
      onPointerLeave: hoverClose,
      onClick: (event: MouseEvent<HTMLButtonElement>) => {
        cancelTimer();
        const anchor = event.currentTarget;
        if (detail?.id === id && detail.pinned) { setDetail(null); return; }
        setDetail({ id, pinned: true, anchor, keyboard: event.detail === 0 });
      },
    };
  }
  function stepDetail(delta: number) {
    const entry = entries[detailIndex + delta];
    const anchor = entry && document.getElementById('log-trigger-' + entry.id);
    if (!(anchor instanceof HTMLButtonElement)) return;
    anchor.scrollIntoView?.({ block: 'nearest' });
    setDetail({ id: entry.id, pinned: true, anchor, keyboard: true });
  }
  function cardKey(event: KeyboardEvent<HTMLElement>) {
    if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
      event.preventDefault();
      stepDetail(event.key === 'ArrowLeft' ? -1 : 1);
      return;
    }
    if (event.key !== 'Tab') return;
    const focusables = [...event.currentTarget.querySelectorAll<HTMLElement>('button:not(:disabled), a[href], input:not(:disabled), [tabindex]:not([tabindex="-1"])')];
    const index = focusables.indexOf(document.activeElement as HTMLElement);
    const leaving = !focusables.length
      || (event.shiftKey && index <= 0)
      || (!event.shiftKey && index === focusables.length - 1);
    if (leaving) { event.preventDefault(); closeDetail(true); }
  }

  function submitFilter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    applyFilter({ search: search.trim(), status: statusFilter || null, cache: appliedRef.current.cache });
  }

  function applyFilter(filter: LogFilter) {
    appliedRef.current = filter;
    setApplied(filter);
    setPending(noPending);
    refreshRequested.current = false;
    filterPending.current = true;
    known.current = 0;
    client.current?.update(subscription());
    setLiveLog(null);
    closeDetail(false);
    setNotice("");
    void load(null, filter);
  }

  function filterBy(term: string) {
    setSearch(term);
    setStatusFilter(applied.status ?? '');
    applyFilter({ ...applied, search: term });
    searchBox.current?.focus();
    searchBox.current?.scrollIntoView?.({ block: 'center' });
  }

  async function navigatePage(history: LogCursor[]) {
    closeDetail(false);
    if (await load(history.at(-1)?.before ?? null, applied, history)) {
      listTop.current?.focus({ preventScroll: true });
      listTop.current?.scrollIntoView?.({ block: 'start' });
    }
  }

  function olderPage() {
    if (page?.next_cursor == null) return;
    const history = atHead ? headCursors(page.entries) : cursors;
    void navigatePage([...history, { before: page.next_cursor, limit: PAGE_SIZE }]);
  }

  function refreshNow() {
    if (!filterPending.current && atHead && client.current?.refresh()) { refreshRequested.current = true; return; }
    void load(null, appliedRef.current);
  }

  function chooseInterval(value: string) {
    const next = value === 'manual' ? null : Number(value) as LiveInterval;
    setLiveInterval(next);
    saveLiveInterval(next);
    setSuspended(false);
    setLiveStopped(false);
  }

  function revealPending() {
    showPending();
    listTop.current?.scrollIntoView({ block: 'start', behavior: reducedMotion ? 'auto' : 'smooth' });
  }

  async function clearLogs() {
    if (confirmation === null || unknownEpoch !== null) return;
    const { epoch: listed } = confirmation;
    setConfirmation(null);
    setClearing(true);
    setNotice("");
    try {
      await api.request("query-log/clear", "POST", { log_epoch: listed });
      setDetail(null);
      setNotice("app.logsCleared");
      await load(null, appliedRef.current);
    } catch (error) {
      if (!(error instanceof StaleRequest)) {
        const unknown = isUnknownStorageMutation(error);
        if (unknown) setUnknownEpoch(listed);
        else setFailure(toConfigIssue(error));
      }
    } finally { setClearing(false); }
  }

  const t = (key: string, params?: Record<string, string | number>) => translate(key, language, params);
  const statuses = ["", "success", "blocked", "error", "dropped"] as const;
  const liveMessage = liveStopped ? 'views.liveStopped'
    : liveStatus === 'reconnecting' ? 'views.liveReconnecting'
      : liveLog?.log === 'unavailable' ? 'views.liveUnavailable' : liveLog?.log === 'checking' ? 'views.liveChecking'
        : interval !== null && isFiltered(applied) ? 'views.liveFilterPaused'
          : interval !== null && slowest ? 'views.liveSorted' : null;
  const hasFilters = isFiltered(applied) || search.trim() !== '' || statusFilter !== '';
  const clearFilters = () => {
    setSearch('');
    setStatusFilter('');
    if (isFiltered(appliedRef.current)) applyFilter({ search: '', status: null, cache: null });
  };
  const disabled = (page && !page.enabled) || liveLog?.log === 'disabled';
  const cacheOptions = ['all', 'cached', 'fresh', 'stale', 'non_cached'].map((cache) => ({
    value: cache, label: t('storage.' + (cache === 'all' ? 'cacheAll' : cache)),
  }));
  const chooseCache = (cache: string) => applyFilter({ search: search.trim(), status: statusFilter || null, cache: cache === 'all' ? null : cache as CacheFilter });
  const maxDuration = Math.max(0, ...entries.map((entry) => entry.duration_ms));
  const clock = useMemo(() => new Intl.DateTimeFormat(language, { hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3, hourCycle: 'h23' }), [language]);
  const date = useMemo(() => new Intl.DateTimeFormat(language, { dateStyle: 'short' }), [language]);
  const milliseconds = useMemo(() => new Intl.NumberFormat(language, { minimumFractionDigits: 2, maximumFractionDigits: 2 }), [language]);

  return <div className="page-stack logs-page">
    <header className="page-head log-head large-title">
      <div><h1>{t("ui.logs")}</h1></div>
      <div className="button-group">
        <button type="button" onClick={() => result && setConfirmation({ epoch: result.page.log_epoch })} disabled={!page?.total || clearing || unknownEpoch !== null}
          className="button quiet clear-log" aria-label={t('ui.clearLogs')} title={t('ui.clearLogs')}><Trash2 size={15} aria-hidden="true" /><span>{t("ui.clearLogs")}</span></button>
        <button type="button" onClick={onOpenSettings} className="button secondary"><Settings2 size={16} aria-hidden="true" />{t("ui.logSettings")}</button>
      </div>
    </header>

    <form className="log-controls panel" onSubmit={submitFilter}>
      <label className="search-input"><span className="sr-only">{t("ui.logSearch")}</span><Search size={17} aria-hidden="true" />
        <input ref={searchBox} value={search} maxLength={256} onChange={(event) => setSearch(event.target.value)} type="search" autoComplete="off" spellCheck={false} placeholder={t("ui.logSearchPlaceholder")} />
      </label>
      <Select label={t("ui.result")} value={statusFilter} className="status-select" onChange={setStatusFilter}
        options={statuses.map((status) => ({ value: status, label: translate(status ? 'ui.' + status : "ui.allResults", language) }))} />
      <Select label={t('storage.cacheFilter')} className="cache-select" value={applied.cache ?? 'all'}
        options={cacheOptions.map((item) => item.value === 'all' ? { ...item, label: t('views.allSources') } : item)} onChange={chooseCache} />
      <button type="submit" className="button primary">{t("ui.filter")}</button>
      <Segmented className="cache-options" label={t('storage.cacheFilter')} value={applied.cache ?? 'all'} options={cacheOptions} onChange={chooseCache} />
      <div className="log-order">
        {hasFilters && <button type="button" className="button quiet" onClick={clearFilters}>{t('ui.clearFilters')}</button>}
        <button className="sort-duration" type="button" aria-pressed={slowest} onClick={() => setSlowest(!slowest)}>
          <ArrowDownWideNarrow size={16} aria-hidden="true" />{t('views.pageSlowest')}
        </button>
      </div>
    </form>
    {disabled && <p className="notice">{t('app.logsDisabled')}</p>}

    <div className="log-toolbar" ref={listTop} tabIndex={-1}>
      <p role="status" className="log-counts muted small">{loading ? t('app.reading')
        : page && updated !== null ? <>
          <strong>{t('views.logPageCount', { count: formatNumber(entries.length, language) })}</strong>
          {!isFiltered(applied) && <span>{t('views.logStored', { total: formatNumber(page.total, language) })}</span>}
          <span>{t('views.logUpdated', { time: formatDate(updated, language, { timeStyle: 'medium' }) })}</span>
        </> : t("ui.logsUnread")}</p>
      <div className="button-group log-live-controls">
        <Segmented className="log-interval" label={t('views.liveRefresh')} value={interval === null ? 'manual' : String(interval)} onChange={chooseInterval}
          options={intervals.map((value) => ({ value, label: value === 'manual' ? t('views.liveManual') : t('views.liveSeconds', { seconds: value }) }))} />
        <button type="button" onClick={refreshNow} disabled={loading} aria-label={t('ui.refreshLatest')} title={t('ui.refreshLatest')} className="button secondary"><RefreshCw size={15} aria-hidden="true" className={loading ? 'spin' : undefined} /><span>{t("ui.refreshLatest")}</span></button>
      </div>
    </div>
    {liveMessage && <p role="status" className="muted small log-live-note">{translate(liveMessage, language)}</p>}
    {failure && <p role="alert" className="notice error">{presentIssue(failure, language)}</p>}
    {notice && <p role="status" className="notice">{translate(notice, language)}</p>}
    {unknownEpoch !== null && <p role="status" className="notice">{translate(clearCheck.state === 'failed' ? 'app.clearLogsUnknown' : clearCheck.state === 'unresolved' ? 'storage.stillUnknown' : 'shell.confirming', language)}</p>}
    {unknownEpoch !== null && (clearCheck.state === 'failed' || clearCheck.state === 'unresolved') && <button type="button" className="button secondary" disabled={loading} onClick={clearCheck.check}>{translate('storage.checkResult', language)}</button>}

    {pending.count > 0 && <div className="log-new-wrap"><button type="button" className="log-new-pill" onClick={revealPending}>
      {pending.count === 1 && !pending.more ? translate('views.newEntriesOne', language) : translate('views.newEntries', language, { count: `${formatNumber(pending.count, language)}${pending.more ? '+' : ''}` })}</button></div>}

    {page === null ? (failure
      ? <div className="panel empty-state" data-tone="bad"><CloudOff size={28} aria-hidden="true" /><p>{translate("app.loadFailed", language)}</p></div>
      : <div className="panel skeleton-stack" aria-hidden="true">{[0, 1, 2, 3, 4].map((index) => <div key={index} className="skeleton" style={{ height: 22 }} />)}</div>)
      : entries.length === 0 ? <div className="panel empty-state"><Inbox size={28} aria-hidden="true" /><p>{translate("views.logsEmpty", language)}</p></div>
        : <div className="panel log-table">
          <table className="data-table" role="table">
            <caption className="sr-only">{t(slowest ? 'views.slowestCaption' : 'views.logsCaption')}</caption>
            <thead><tr>
              {(['time', 'query', 'logType', 'clientTransport', 'logOutcome', 'path', 'duration'] as const).map((key) =>
                <th key={key} scope="col" className={'col-' + key}>{t('views.' + key)}</th>)}
              <th scope="col" className="col-details"><span className="sr-only">{t("views.details")}</span></th>
            </tr></thead>
            <tbody>{entries.map((entry) => <tr key={entry.id} className="log-row" data-open={openId === entry.id || undefined} data-enter={entry.id > enterAfter || undefined}
              onClick={(event) => {
                if ((event.target as Element).closest('button') || window.getSelection()?.isCollapsed === false) return;
                event.currentTarget.querySelector('button')?.click();
              }}>
              <td className="col-time num" title={date.format(entry.time_ms)}>
                <time dateTime={new Date(entry.time_ms).toISOString()}>{clock.format(entry.time_ms)}</time>
                <small>{date.format(entry.time_ms)}</small>
              </td>
              <td className="col-query"><span className="mono log-name">{entry.name || t("views.unreadableQuery")}</span></td>
              <td className="col-logType"><span className="qtype">{entry.qtype || "—"}</span></td>
              <td className="col-clientTransport"><span className="mono">{entry.client}</span><small>{entry.transport.toUpperCase()}</small></td>
              <td className="col-logOutcome"><span className="badge" data-status={entry.status}>{t(statusLabel(entry.status))}</span>
                <small>{entry.rcode || t('views.noResponse')}</small></td>
              <td className="col-path"><span data-path={entry.cache}>{t(pathLabel(entry.cache))}</span></td>
              <td className="col-duration num">{milliseconds.format(entry.duration_ms)} ms
                <span className="log-latency" aria-hidden="true"><i style={{ width: (maxDuration ? entry.duration_ms / maxDuration * 100 : 0) + '%' }} /></span></td>
              <td className="col-details"><button id={'log-trigger-' + entry.id} type="button" className="icon-button log-detail-button" aria-label={t("views.queryDetails")}
                aria-haspopup="dialog" aria-expanded={openId === entry.id} aria-controls={openId === entry.id ? detailId(entry.id) : undefined} {...detailEvents(entry.id)}>
                <ChevronRight size={17} aria-hidden="true" /></button></td>
            </tr>)}</tbody>
          </table>
        </div>}
    <AnimatePresence>{detail && detailEntry && openId !== null && <DetailPopover id={detailId(detail.id)} label={t("views.queryDetails")} anchor={detail.anchor} focus={detail.keyboard} onClose={() => closeDetail(false)}
      toolbar={detail.pinned && <div className="detail-toolbar">
        <strong>{t('views.queryDetails')}</strong>
        <span className="num muted" aria-label={t('views.logCounter', { current: detailIndex + 1, count: entries.length })}>{detailIndex + 1} / {entries.length}</span>
        <button type="button" className="icon-button" disabled={detailIndex === 0} onClick={() => stepDetail(-1)} aria-label={t('views.previousEntry')} title={t('views.previousEntry')}><ChevronUp size={18} /></button>
        <button type="button" className="icon-button" disabled={detailIndex === entries.length - 1} onClick={() => stepDetail(1)} aria-label={t('views.nextEntry')} title={t('views.nextEntry')}><ChevronDown size={18} /></button>
        <button type="button" className="icon-button" onClick={() => closeDetail(true)} aria-label={t('ui.closeDialog')}><X size={18} /></button>
      </div>}
      onPointerEnter={(event) => { if (event.pointerType === 'mouse') cancelTimer(); }} onPointerLeave={hoverClose}
      onPointerDown={(event) => {
        if (!detail.pinned && !(event.target as Element).closest('button')) setDetail((current) => current && { ...current, pinned: true });
      }} onKeyDown={cardKey}>
      <LogDetail entry={detailEntry} language={language} sourceNames={sourceNames} onFilter={filterBy} />
    </DetailPopover>}</AnimatePresence>

    {page && (page.next_cursor !== null || !atHead) && <nav className="log-pagination" aria-label={t('views.logPages')}>
      {!atHead && <button type="button" className="button quiet" onClick={() => void navigatePage([])} disabled={loading}><ArrowUpToLine size={15} />{t('views.latestPage')}</button>}
      {cursors.length > 1 && <button type="button" className="button secondary" onClick={() => void navigatePage(cursors.slice(0, -1))} disabled={loading}><ArrowLeft size={15} />{t('views.newer')}</button>}
      {page.next_cursor !== null && <button type="button" onClick={olderPage} disabled={loading}
        className="button secondary">{t("ui.earlier")}<ArrowRight size={15} /></button>}
    </nav>}

    <Drawer open={confirmation !== null} variant="sheet" title={translate('app.clearLogsTitle', language)} closeLabel={translate('ui.closeDialog', language)} onClose={() => setConfirmation(null)}>
      <p id="log-clear-help" className="sheet-message muted">{translate("storage.confirmLogs", language)}</p>
      <div className="action-sheet">
        <button type="button" onClick={() => void clearLogs()} className="button destructive">{translate("app.clearLogs", language)}</button>
        <button type="button" onClick={() => setConfirmation(null)} className="button secondary">{translate("ui.cancel", language)}</button>
      </div>
    </Drawer>
  </div>;
}
