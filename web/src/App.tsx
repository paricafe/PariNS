import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { motion, useReducedMotion } from 'motion/react';
import { SPRING_IOS, SPRING_IOS_FAST } from './components/beui/motion';
import { Navigate, NavLink, Route, Routes, useLocation, useNavigate, useNavigationType } from 'react-router-dom';
import { Activity, BookOpenText, ChevronRight, CircleArrowUp, Database, FileCode2, Filter, Layers, LockKeyhole, LogOut, Menu, Network, Settings2 } from 'lucide-react';
import { LoginPage, SetupPage } from './AuthPages';
import { translate, presentIssue, type Language } from './i18n';
import { useAppearance, type Appearance } from './appearance/useAppearance';
import { ConfigProvider, needsFormFlush, toConfigIssue, useConfig, type ConfigIssue } from './config/context';
import { ReviewChanges } from './pages/config/ReviewChanges';
import { SettingsPage } from './pages/config/SettingsPage';
import { OverviewPage, LogsPage } from './pages/observability';
import { SessionProvider, useSession } from './session/context';
import { Button, Drawer } from './components/beui';
import { ConfirmProvider, useConfirm } from './components/ConfirmProvider';
import { TransportHint, transportChangeText } from './components/TransportHint';
import { BannerProvider, useBanner } from './components/Banner';
import { Select } from './components/Popover';
import { ThemeButton } from './components/ThemeButton';
import { AppearanceSheet } from './components/AppearanceSheet';
import { Backdrop } from './components/Backdrop';
import { UpdatesProvider } from './features/updates/context';
import { UpdateHint } from './features/updates/UpdatePanel';
import { AccountControls } from './features/account/AccountControls';
import { useAutoConfirm } from './components/useAutoConfirm';
import { getPath } from './model/config';
import { ConfigErrorNotice, formatFieldPath } from './config/fieldErrors';

const navigation = [
  { path: '/overview', key: 'overview', icon: Activity, group: 'observe' },
  { path: '/logs', key: 'logs', icon: BookOpenText, group: 'observe' },
  { path: '/cache', key: 'cache', icon: Layers, group: 'observe' },
  { path: '/dns', key: 'dns', icon: Network, group: 'config' },
  { path: '/filters', key: 'filters', icon: Filter, group: 'config' },
  { path: '/security', key: 'security', icon: LockKeyhole, group: 'config' },
  { path: '/storage', key: 'storage', icon: Database, group: 'config' },
  { path: '/runtime', key: 'runtime', icon: Settings2, group: 'config' },
  { path: '/updates', key: 'updates', icon: CircleArrowUp, group: 'config' },
  { path: '/advanced', key: 'advanced', icon: FileCode2, group: 'config' },
] as const;

function upstreamServers(settings: unknown): number | null {
  const servers = getPath(settings, 'upstreams.servers');
  return Array.isArray(servers) ? servers.length : null;
}

function Preferences({ appearance }: { appearance: Appearance }) {
  const { language } = appearance;
  return <div className="preferences">
    <Select label={translate('ui.language', language)} value={language} onChange={(next) => appearance.changeLanguage(next as Language)} options={[{ value: 'zh-CN', label: '简体中文' }, { value: 'en', label: 'English' }]} />
    <ThemeButton theme={appearance.theme} language={language} onChange={appearance.changeTheme} />
    <AppearanceSheet appearance={appearance} />
  </div>;
}

export function SaveBar({ language }: { language: Language }) {
  const reduced = useReducedMotion();
  const { draft, dirty, changes, busy, progress, prepareSave, commitPrepared, reload, resolveUnknown, resolveConflict, setError, discard } = useConfig();
  const { transportChanged } = useSession();
  const confirmAction = useConfirm();
  const banner = useBanner();
  const t = (key: string) => translate(key, language);
  const rollbackPending = Boolean(draft?.pendingRollback);
  const [changedElsewhere, setChangedElsewhere] = useState(false);
  useEffect(() => { if (!draft?.unknownApply) setChangedElsewhere(false); }, [draft?.unknownApply]);
  const confirmation = useAutoConfirm(Boolean(draft?.unknownApply), async () => {
    const result = await resolveUnknown();
    return result === 'pending' ? undefined : result;
  }, (result) => {
    if (result === 'applied') banner(t(rollbackPending ? 'app.rollbackComplete' : 'app.configSaved'));
    else setChangedElsewhere(true);
  });
  const visible = Boolean(draft && (dirty || draft.unknownApply || draft.conflict));
  const bar = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const element = bar.current;
    if (!element) return;
    const revealField = () => {
      const field = document.activeElement;
      if (!(field instanceof HTMLElement) || !field.matches('main :is(input, textarea, select, button)')) return;
      const bounds = field.getBoundingClientRect();
      const overlap = bounds.bottom - element.offsetTop + 12;
      if (overlap > 0 && bounds.top > 84) window.scrollBy({ top: Math.min(overlap, bounds.top - 84), behavior: 'instant' });
    };
    revealField();
    document.addEventListener('focusin', revealField);
    return () => document.removeEventListener('focusin', revealField);
  }, [visible]);
  if (!draft || !visible) return null;
  const settleFocus = () => requestAnimationFrame(() => { if (!document.activeElement || document.activeElement === document.body) document.getElementById('main-content')?.focus({ preventScroll: true }); });
  const runSave = async (trigger: HTMLElement) => {
    try {
      const prepared = await prepareSave();
      const change = prepared.transportChange;
      if (change && !await confirmAction(`${transportChangeText(change, language)} ${t(change.requires_http_confirmation ? 'app.confirmHttpDowngrade' : 'app.confirmTransportChange')}`, 'app.save', trigger)) return;
      const result = await commitPrepared(prepared);
      if (result.transportChange) { discard(); transportChanged(result.transportChange); return; }
      if (result.refreshed) { banner(t(result.restartRequired ? 'app.savedRestarted' : 'app.savedApplied')); settleFocus(); }
    } catch (reason) { setError(toConfigIssue(reason)); }
  };
  const discardChanges = () => void confirmAction(t('app.discardHelp'), 'app.discard').then((accepted) => { if (accepted) void reload().then(settleFocus).catch(() => {}); });
  const conflict = draft.conflict;
  const status = draft.unknownApply ? t(changedElsewhere ? 'api.REVISION' : confirmation.state === 'unresolved' ? 'app.saveStillUnknown' : confirmation.state === 'failed'
    ? draft.pendingRollback ? 'app.rollbackNeedsCheck' : 'app.saveUnknown' : 'shell.confirming')
    : conflict ? t('app.changedElsewhere') : progress ? t(progress) : draft.toml !== draft.original ? t('shell.unsaved') : changes === 1 ? t('shell.unsavedOne') : translate('shell.unsavedMany', language, { count: changes });
  const detail = conflict ? conflict.issue ? presentIssue(conflict.issue, language)
    : conflict.paths.length ? translate('app.conflictFields', language, { fields: conflict.paths.map((path) => formatFieldPath(path, language)).join(', ') }) : t('app.conflictToml')
    : draft.merged && !draft.unknownApply ? t('app.mergedElsewhere') : null;
  return <motion.div ref={bar} className="save-bar" role="region" aria-label={t('ui.draft')} initial={reduced ? false : { opacity: 0, y: 40, scale: .96 }} animate={{ opacity: 1, y: 0, scale: 1 }} transition={reduced ? { duration: 0 } : SPRING_IOS}>
    <div className="save-bar-content"><div className="save-status"><strong role={conflict || draft.merged || progress || draft.unknownApply ? 'status' : undefined}>{status}</strong>
      {detail && <p className="small muted save-bar-detail">{detail}</p>}
      {draft.unknownApply && draft.pendingTransportChange && <TransportHint change={draft.pendingTransportChange} language={language} link />}</div>
      <div className="button-group">
        {(draft.unknownApply || conflict) && <ReviewChanges language={language} />}
        {draft.unknownApply ? <><button type="button" className="button secondary" disabled={busy} onClick={discardChanges}>{t('app.discard')}</button>
        {(confirmation.state === 'unresolved' || confirmation.state === 'failed') && <button type="button" className="button primary" disabled={busy} onClick={confirmation.check}>{t(draft.pendingRollback ? 'app.checkRollback' : 'app.checkSave')}</button>}</>
        : conflict ? <>
          <button type="button" className="button secondary" disabled={busy} onClick={() => void resolveConflict('theirs').then(settleFocus).catch(() => {})}>{t('app.keepTheirs')}</button>
          <Button variant="primary" disabled={busy} onClick={() => void resolveConflict('mine').catch(() => {})}>{t('app.keepMine')}</Button></>
        : <>
        <button type="button" className="button quiet" disabled={busy} onClick={discardChanges} aria-label={t('app.discard')}>{t('shell.discardShort')}</button>
        <ReviewChanges language={language} onSave={(trigger) => void runSave(trigger)} />
        <Button variant="primary" disabled={busy} onClick={(event) => void runSave(event.currentTarget)}>{t('app.save')}</Button></>}</div>
    </div>
  </motion.div>;
}

function ReadyConsole({ appearance }: { appearance: Appearance }) {
  const { language } = appearance;
  const { api, logout } = useSession();
  const config = useConfig();
  const confirmAction = useConfirm();
  const navigate = useNavigate();
  const location = useLocation();
  const navigationType = useNavigationType();
  const reduced = useReducedMotion();
  const [navigationHint, setNavigationHint] = useState<{ label: string; left: number; top: number; anchor: HTMLElement } | null>(null);
  const hintTimer = useRef<number | undefined>(undefined);
  const routeContent = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (navigationType === 'POP') return;
    window.scrollTo({ top: 0, left: 0, behavior: 'instant' });
    document.getElementById('main-content')?.focus({ preventScroll: true });
  }, [location.key, navigationType]);
  useEffect(() => {
    const element = routeContent.current;
    if (!element?.animate || reduced) return;
    const animation = element.animate([{ opacity: .5 }, { opacity: 1 }], { duration: 160, easing: 'ease-out' });
    return () => animation.cancel();
  }, [location.pathname, reduced]);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [logoutError, setLogoutError] = useState<ConfigIssue | null>(null);
  useEffect(() => { setMobileOpen(false); setNavigationHint(null); }, [location.pathname]);
  useEffect(() => {
    if (!navigationHint) return;
    const hide = () => { window.clearTimeout(hintTimer.current); setNavigationHint(null); };
    const key = (event: KeyboardEvent) => { if (event.key === 'Escape') hide(); };
    window.addEventListener('scroll', hide, true);
    window.addEventListener('resize', hide);
    window.addEventListener('keydown', key);
    return () => { window.clearTimeout(hintTimer.current); window.removeEventListener('scroll', hide, true); window.removeEventListener('resize', hide); window.removeEventListener('keydown', key); };
  }, [navigationHint]);
  useEffect(() => {
    if (!config.dirty) return;
    const warning = (event: BeforeUnloadEvent) => { event.preventDefault(); event.returnValue = ''; };
    window.addEventListener('beforeunload', warning);
    return () => window.removeEventListener('beforeunload', warning);
  }, [config.dirty]);
  const t = (key: string) => translate(`ui.${key}`, language);
  const signOut = async () => {
    if (config.busy || config.locked) return;
    if (config.dirty && !await confirmAction(translate('app.logoutHelp', language), 'ui.logout')) return;
    config.discard();
    try { await logout(); } catch (reason) { setLogoutError(toConfigIssue(reason)); }
  };
  const current = navigation.find((item) => item.path === location.pathname);
  useEffect(() => { document.title = `${current ? t(current.key) : t('overview')} · PariNS`; }, [current, language]);
  const showNavigationHint = (element: HTMLElement, label: string) => {
    window.clearTimeout(hintTimer.current);
    if (!window.matchMedia?.('(min-width: 768px) and (max-width: 1023px)').matches) return;
    const box = element.getBoundingClientRect();
    setNavigationHint({ label, left: box.right + 8, top: (box.top + box.bottom) / 2, anchor: element });
  };
  const hideNavigationHint = () => { window.clearTimeout(hintTimer.current); hintTimer.current = window.setTimeout(() => setNavigationHint(null), 100); };
  const nav = (scope: string) => <nav className="nav-groups" aria-label={t('pagesLabel')}>
    {(['observe', 'config'] as const).map((group) => <div className="nav-group" key={group}>
      <span className="nav-caption">{t(group === 'observe' ? 'observe' : 'configuration')}</span>
      {navigation.filter((item) => item.group === group).map((item) => <NavLink key={item.path} to={item.path} aria-label={t(item.key)} className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}
        onFocus={(event) => showNavigationHint(event.currentTarget, t(item.key))}
        onBlur={(event) => { if (!event.currentTarget.matches(':hover')) hideNavigationHint(); }}
        onPointerEnter={(event) => showNavigationHint(event.currentTarget, t(item.key))}
        onPointerLeave={(event) => { if (document.activeElement !== event.currentTarget) hideNavigationHint(); }} onClick={(event) => {
        const draft = config.draft;
        if (item.path === '/advanced' && needsFormFlush(draft)) {
          event.preventDefault();
          void config.preview().then(() => { setMobileOpen(false); navigate('/advanced'); }).catch(() => {});
          return;
        }
        if (item.path !== '/advanced' && location.pathname === '/advanced' && draft?.stale) {
          event.preventDefault();
          void config.ensureParsed().then(() => { setMobileOpen(false); navigate(item.path); }).catch(() => {});
          return;
        }
        setMobileOpen(false);
      }}>{({ isActive }) => <><item.icon size={18} strokeWidth={1.8} aria-hidden="true" /><span>{t(item.key)}</span>{isActive && <motion.i className="nav-indicator" aria-hidden="true" layoutId={`navigation-${scope}`} transition={reduced ? { duration: 0 } : SPRING_IOS_FAST} />}</>}</NavLink>)}
    </div>)}
  </nav>;
  return <div className="app-shell">
    {navigationHint && createPortal(<span className="nav-tooltip" aria-hidden="true" style={{ left: navigationHint.left, top: navigationHint.top }}
      onPointerEnter={() => window.clearTimeout(hintTimer.current)} onPointerLeave={() => { if (document.activeElement !== navigationHint.anchor) hideNavigationHint(); }}>{navigationHint.label}</span>, document.body)}
    <aside className="sidebar" aria-label={t('navLabel')}>
      <div className="sidebar-brand"><span className="brand-mark" aria-hidden="true">P</span><span><strong>PariNS</strong><small>{t('brand')}</small></span></div>
      {nav('desktop')}
    </aside>
    <Drawer open={mobileOpen} onClose={() => setMobileOpen(false)} title={<span className="brand-link"><span className="brand-mark" aria-hidden="true">P</span>PariNS</span>} side="left" closeLabel={t('closeNavigation')}>{nav('mobile')}</Drawer>
    <div className="shell-main"><header className="topbar">
      <button type="button" className="icon-button mobile-menu" onClick={() => setMobileOpen(true)} aria-label={t('showNavigation')}><Menu size={20} /></button>
      <span className="mobile-brand">PariNS</span>
      <div className="topbar-path" aria-hidden="true">
        <span>{t(current?.group === 'config' ? 'configuration' : 'observe')}</span>
        <ChevronRight size={15} /><strong className="topbar-title">{current ? t(current.key) : t('overview')}</strong>
      </div><span className="spacer" />
      <Preferences appearance={appearance} /><span className="toolbar-divider" aria-hidden="true" /><AccountControls language={language} /><button type="button" className="button quiet logout-button" aria-label={t('logout')} title={t('logout')} disabled={config.busy || config.locked} onClick={() => void signOut()}><LogOut size={16} aria-hidden="true" /><span className="logout-label">{t('logout')}</span></button>
    </header><main id="main-content" tabIndex={-1} className="main-content">
      {logoutError && <p role="alert" className="notice error">{presentIssue(logoutError, language)}</p>}
      {config.error && (location.pathname === '/overview' || location.pathname === '/logs') && <ConfigErrorNotice error={config.error} language={language} onDismiss={() => config.setError(null)} />}
      <div ref={routeContent} className="route-content"><Routes>
        <Route path="/overview" element={<><UpdateHint language={language} /><OverviewPage api={api} language={language} onOpenDns={() => navigate('/dns')}
          onOpenLogs={(blocked) => navigate('/logs', { state: { blocked } })} onOpenCache={() => navigate('/cache')} upstreamCount={upstreamServers(config.draft?.base)} /></>} />
        <Route path="/logs" element={<LogsPage api={api} language={language} initialBlocked={location.state?.blocked === true} onOpenSettings={() => navigate('/storage')} sourceNames={Object.fromEntries((config.draft?.savedSources ?? []).map((source) => [source.id, source.name]))} />} />
        {(['dns', 'cache', 'filters', 'security', 'storage', 'runtime', 'updates', 'advanced'] as const).map((pageId) => <Route key={pageId} path={`/${pageId}`} element={<SettingsPage pageId={pageId} language={language} />} />)}
        <Route path="*" element={<Navigate to="/overview" replace />} />
      </Routes></div>
    </main></div><SaveBar language={language} />
  </div>;
}

function RootView() {
  const appearance = useAppearance();
  const { state, recheck, retryLogout, confirmLogout, api } = useSession();
  const t = (key: string) => translate(key, appearance.language);
  useEffect(() => {
    if (state.phase === 'ready') return;
    document.title = state.phase === 'login' ? `${t('ui.loginTitle')} · PariNS`
      : state.phase === 'setup' ? `${t('ui.setupTitle')} · PariNS` : t('ui.title');
  }, [state.phase, appearance.language]);
  const logoutCheck = useAutoConfirm(state.phase === 'logout-unknown' && state.logout === 'unconfirmed', confirmLogout, () => {});
  const stateText = state.phase === 'logout-unknown'
    ? state.logout === 'signed-in' ? 'app.stillSignedIn' : state.logout === 'unconfirmed' && logoutCheck.state === 'failed' ? 'app.logoutUnknown'
      : state.logout === 'unconfirmed' ? 'shell.confirming' : 'app.working'
    : state.phase === 'checking' ? 'ui.connecting' : state.phase === 'cookie-unavailable' ? 'app.cookieUnavailable' : state.phase === 'transport-change' ? 'app.transportChanged' : state.phase === 'setup-unknown' ? 'app.setupUnknown' : 'app.startFailed';
  return <>
    <Backdrop background={appearance.background} image={appearance.image} overlay={appearance.overlay} dark={appearance.dark} />
    <a href="#main-content" className="skip-link" onClick={(event) => { event.preventDefault(); document.getElementById('main-content')?.focus(); }}>{t('ui.skip')}</a>
    {state.phase !== 'ready' && <header className="auth-topbar"><a href="/#/overview" className="brand-link"><span className="brand-mark" aria-hidden="true">P</span>PariNS</a><Preferences appearance={appearance} /></header>}
    <ConfigProvider api={api} active={state.phase === 'ready'} refreshSession={recheck}><UpdatesProvider active={state.phase === 'ready'}>{state.phase === 'ready' ? <ConfirmProvider language={appearance.language}><ReadyConsole appearance={appearance} /></ConfirmProvider>
      : state.phase === 'setup' ? <main id="main-content" tabIndex={-1}><ConfirmProvider language={appearance.language}><SetupPage language={appearance.language} /></ConfirmProvider></main>
        : state.phase === 'login' ? <main id="main-content" tabIndex={-1}><LoginPage language={appearance.language} /></main>
          : <main id="main-content" tabIndex={-1} className="state-page"><div className="state-card"><h1>{t('ui.title')}</h1>
            <p role="status">{t(stateText)}</p>
            {state.phase === 'setup-unknown' && state.nextOrigin && <a href={`${state.nextOrigin}${window.location.pathname}${window.location.hash}`}>{t('app.openNewAddress')} · {state.nextOrigin}</a>}
            {state.phase === 'transport-change' && (state.nextOrigin ? <a href={`${state.nextOrigin}${window.location.pathname}${window.location.hash}`}>{t('app.openNewAddress')} · {state.nextOrigin}</a> : <p>{t('app.transportAddressUnknown')}</p>)}
            {state.error && <p className="muted small">{state.error}</p>}
            {state.phase === 'logout-unknown' ? state.logout === 'signed-in' ? <button className="button primary" type="button" onClick={() => void retryLogout().catch(() => {})}>{t('app.logout')}</button>
              : logoutCheck.state === 'failed' && <button className="button secondary" type="button" onClick={logoutCheck.check}>{t('storage.checkResult')}</button>
              : state.phase !== 'checking' && state.phase !== 'transport-change' && <button className="button secondary" type="button" onClick={() => void recheck()}>{t('ui.reconnect')}</button>}
          </div></main>}</UpdatesProvider></ConfigProvider>
  </>;
}

export default function App() { return <SessionProvider><BannerProvider><RootView /></BannerProvider></SessionProvider>; }
