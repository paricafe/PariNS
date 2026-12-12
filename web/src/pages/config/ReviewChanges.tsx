import { useMemo, useRef, useState } from 'react';
import { CircleCheck, FileDiff, TriangleAlert } from 'lucide-react';
import { changedPaths, settingField, toConfigIssue, useConfig, type ConfigDraft, type ConfigIssue, type ConfigReview } from '../../config/context';
import { formatFieldPath } from '../../config/fieldErrors';
import { formatUnitAmount, presentIssue, translate, type Language } from '../../i18n';
import { diffSettings, getPath, ModelError, settingPages, type SettingsObject } from '../../model';
import { unitFamily } from '../../model/units';
import { Drawer } from '../../components/beui';
import { TransportHint } from '../../components/TransportHint';
import { lineDiff } from './lineDiff';

const groups = Object.values(settingPages).flatMap((page) => page.groups);

function fieldLabel(path: string, language: Language): string {
  const group = groups.find((item) => item.fields.some((field) => field.path === path));
  const label = formatFieldPath(path, language);
  return group && (group.optional || path.endsWith('.enabled')) ? translate(group.titleKey, language) + ' · ' + label : label;
}

function displayValue(path: string, value: unknown, language: Language): string {
  if (value == null) return translate('views.none', language);
  if (path.startsWith('cache.rules.')) {
    if (path.endsWith('.suffix')) return translate(value ? 'views.suffix' : 'views.exact', language);
    if (path.endsWith('.bypass')) return translate(value ? 'views.bypass' : 'views.allow', language);
  }
  if (path.startsWith('filter_subscriptions.sources.')) {
    if (path.endsWith('.format')) return translate('subscriptions.' + value, language);
    if (path.endsWith('.block_response')) return translate('settings.filter.block_response.' + value, language);
  }
  if (typeof value === 'boolean') return translate(value ? 'shell.setupYes' : 'shell.setupNo', language);
  const family = unitFamily(path);
  if (family && typeof value === 'number') return formatUnitAmount(value, family, language);
  if (typeof value === 'string') {
    const option = settingField(path)?.options?.find(([key]) => key === value);
    return option ? translate(option[1], language) : value || '""';
  }
  if (Array.isArray(value) && value.length && value.every((item) => typeof item === 'string')) return value.join('\n');
  return JSON.stringify(value, null, 2);
}

interface ChangeRow { path: string; saved: unknown; proposed: unknown }

function comparisonRows(before: SettingsObject, after: SettingsObject): ChangeRow[] {
  const rows: ChangeRow[] = [];
  for (const path of changedPaths(diffSettings(before, after))) {
    const saved = getPath(before, path);
    const proposed = getPath(after, path);
    if (path === 'cache.rules' || path === 'filter_subscriptions.sources') {
      const previous = saved as SettingsObject[];
      const next = proposed as SettingsObject[];
      for (let index = 0; index < Math.max(previous.length, next.length); index++) {
        const left = previous[index];
        const right = next[index];
        for (const key of Object.keys({ ...left, ...right })) {
          if ((left?.[key] ?? null) === (right?.[key] ?? null)) continue;
          rows.push({ path: [path, index, key].join('.'), saved: left?.[key], proposed: right?.[key] });
        }
      }
    } else if (proposed === null && saved && typeof saved === 'object' && !Array.isArray(saved)) {
      for (const child of changedPaths({ [path]: saved })) {
        rows.push({ path: child, saved: getPath(before, child), proposed: null });
      }
    } else {
      rows.push({ path, saved, proposed });
    }
  }
  return rows;
}

function Comparison({ draft, result, language }: { draft: ConfigDraft; result?: ConfigReview; language: Language }) {
  const t = (key: string) => translate(key, language);
  const toml = result?.toml ?? draft.toml;
  const diff = useMemo(() => lineDiff(draft.original, toml), [draft.original, toml]);
  const rows = result ? comparisonRows(draft.base, result.settings) : [];
  if (toml === draft.original) return <p>{t('app.noChanges')}</p>;
  return <>
    {rows.length > 0 && <div className="change-list">
      <div className="change-heading"><span>{t('shell.field')}</span><span>{t('shell.savedValue')}</span><span>{t('shell.draftValue')}</span></div>
      {rows.map(({ path, saved, proposed }) => {
        const label = fieldLabel(path, language);
        return <dl className="change-row" key={path}>
          <dt>{label}{path !== label && <code>{path}</code>}</dt>
          <dd><span>{t('shell.savedValue')}</span>{displayValue(path, saved, language)}</dd>
          <dd><span>{t('shell.draftValue')}</span>{displayValue(path, proposed, language)}</dd>
        </dl>;
      })}
    </div>}
    <details className="toml-comparison" open={!rows.length}>
      <summary>{t('shell.showToml')}</summary>
      <p className="muted small">{t('app.diffHelp')}</p>
      <pre tabIndex={0} className="diff-lines"><code>{diff.map((line, index) =>
        <span className={`diff-${line.kind}`} key={index}>{line.kind === 'add' ? '+ ' : line.kind === 'remove' ? '− ' : '  '}{line.text}</span>)}</code></pre>
    </details>
  </>;
}

interface ReviewState { draft: ConfigDraft; result?: ConfigReview; error?: ConfigIssue }

export function ReviewChanges({ language, onSave }: { language: Language; onSave?(trigger: HTMLElement): void }) {
  const { draft, busy, review, setError } = useConfig();
  const [state, setState] = useState<ReviewState | null>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const t = (key: string) => translate(key, language);
  if (!draft) return null;
  const readOnly = Boolean(draft.unknownApply || draft.conflict);
  if (readOnly && draft.toml === draft.original) return null;
  const open = async () => {
    const pending = { draft };
    setState(pending);
    if (readOnly) return;
    try {
      const result = await review();
      setState((current) => current === pending ? { draft, result, error: result.issue } : current);
    } catch (reason) {
      setState((current) => current === pending ? { draft, error: toConfigIssue(reason) } : current);
    }
  };
  const { result, error } = state ?? {};
  const close = () => {
    setState(null);
    if (error) setError(error);
  };
  const change = result?.impact ? result.impact.transport_change : result?.transport_change;
  const restart = result?.impact?.restart_required;
  const ImpactIcon = restart || !result?.impact ? TriangleAlert : CircleCheck;
  return <>
    <button ref={trigger} type="button" className="button secondary review-changes" disabled={busy && !readOnly} onClick={() => void open()}>
      <FileDiff size={16} aria-hidden="true" />{t('app.showChanges')}
    </button>
    <Drawer open={state?.draft === draft} variant="sheet" className="diff-sheet" title={t('app.diffTitle')} closeLabel={t('ui.closeDialog')} onClose={close}>
      <div className="review-body">
        {!readOnly && (error ? <p className="notice error" role="alert">{error instanceof ModelError && error.path && <strong>{formatFieldPath(error.path, language)} · </strong>}{presentIssue(error, language)}</p>
          : !result ? <p role="status">{t('app.working')}</p>
            : result.toml !== draft.original && <p role="status" className="save-impact" data-warning={restart || !result.impact || undefined}>
              <ImpactIcon size={18} aria-hidden="true" />{t(!result.impact ? 'shell.subscriptionCheck' : restart ? 'app.validRestart' : 'app.validCache')}
            </p>)}
        {change && <TransportHint change={change} language={language} />}
        {(readOnly || result || (error && draft.stale)) && <Comparison draft={draft} result={result} language={language} />}
      </div>
      <div className="button-group review-actions">
        <button type="button" className="button secondary" onClick={close}>{t(readOnly ? 'ui.closeDialog' : 'shell.editAgain')}</button>
        {onSave && result && !error && result.toml !== draft.original && <button type="button" className="button primary" disabled={busy} onClick={() => {
          setState(null);
          onSave(trigger.current!);
        }}>{t('app.save')}</button>}
      </div>
    </Drawer>
  </>;
}
