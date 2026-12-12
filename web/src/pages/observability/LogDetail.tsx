import { useId, type ReactNode } from 'react';
import { Search } from 'lucide-react';
import { formatDate, formatNumber, translate, type Language } from '../../i18n';
import { InfoTip } from '../../components/InfoTip';
import { decisionLabel, diagnosticLabel, scopeNote } from './diagnostics';
import { pathLabel, statusLabel, type LogEntry } from './logs';
import { UpstreamAttempts } from './TransportDiagnostics';

function DetailRow({ label, children }: { label: string; children: ReactNode }) {
  return <div className="log-detail-row">
    <dt>{label}</dt><dd>{children}</dd>
  </div>;
}

export function LogDetail({ entry, language, sourceNames, onFilter }: { entry: LogEntry; onFilter(value: string): void; language: Language; sourceNames: Readonly<Record<string, string>> }) {
  const id = useId();
  const none = translate("views.none", language);
  const answer = entry.answer.map((record) => `${record.name} ${record.ttl} ${record.record_type} ${record.data}`).join("\n");
  return <div className="log-detail">
    <section className="query-summary" aria-labelledby={`${id}-summary`}>
      <h3 className="mono" id={`${id}-summary`}>{entry.name || translate("views.unreadableQuery", language)}</h3>
      <div className="query-facts">
        <span className="qtype">{entry.qtype || '—'}</span>
        <span className="badge" data-status={entry.status}>{translate(statusLabel(entry.status), language)}</span>
        <span>{entry.rcode || translate("views.noResponse", language)}</span>
        <strong className="num">{formatNumber(entry.duration_ms, language, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} ms</strong>
      </div>
      <dl>
        <DetailRow label={translate("views.time", language)}>{formatDate(entry.time_ms, language, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3 })}</DetailRow>
        <DetailRow label={translate("views.clientTransport", language)}><span className="mono">{entry.client}</span> · {entry.transport.toUpperCase()}</DetailRow>
        <DetailRow label={translate("views.path", language)}>{translate(pathLabel(entry.cache), language)}</DetailRow>
        {entry.block && <>
          <DetailRow label={translate("subscriptions.witness", language)}><code>{entry.block.rule}</code></DetailRow>
          <DetailRow label={translate("views.blockSource", language)}>{entry.block.source_id === null ? translate("subscriptions.local", language) : sourceNames[entry.block.source_id] || entry.block.source_id}</DetailRow>
          <DetailRow label={translate("settings.filter.block_response.label", language)}>{translate(`settings.filter.block_response.${entry.block.response}`, language)}</DetailRow>
        </>}
      </dl>
      <div className="query-shortcuts">
        {entry.name && <button type="button" className="inline-action" onClick={() => onFilter(entry.name)}><Search size={14} />{translate('views.queryFilter', language)}</button>}
        {entry.client && <button type="button" className="inline-action" onClick={() => onFilter(entry.client)}><Search size={14} />{translate('views.clientFilter', language)}</button>}
      </div>
    </section>
    <section aria-labelledby={`${id}-answers`}><h3 id={`${id}-answers`}>{translate("views.answers", language)}</h3>
      <pre className="log-answers">{answer || translate("views.noAnswers", language)}</pre>
      {entry.answer_truncated && <p className="muted small">{translate("views.answerTruncated", language)}</p>}
    </section>
    <section aria-labelledby={`${id}-process`}><h3 id={`${id}-process`}>{translate('views.processing', language)}</h3>
      <dl>
        <DetailRow label={translate('reliability.lookup', language)}>{decisionLabel('lookup', entry.cache_lookup, language)}</DetailRow>
        <DetailRow label={translate('reliability.store', language)}>{decisionLabel('store', entry.cache_store, language)}</DetailRow>
        <DetailRow label={translate('reliability.cacheScope', language)}>{entry.cache_scope ? <>{scopeNote(entry.cache_scope, language)} <InfoTip text={entry.cache_scope} label={translate('reliability.rawScope', language)} /></> : none}</DetailRow>
        <DetailRow label={translate("views.upstream", language)}>{entry.upstream || none}</DetailRow>
        <DetailRow label={translate('reliability.relation', language)}>{entry.upstream_relation ? diagnosticLabel(`relation_${entry.upstream_relation}`, language) : none}</DetailRow>
        {entry.failure_stage && <DetailRow label={translate('reliability.operationFailure', language)}>{diagnosticLabel(`stage_${entry.failure_stage}`, language)}{entry.failure_reason && ` · ${diagnosticLabel(`upstream_reason_${entry.failure_reason}`, language)}`}</DetailRow>}
      </dl></section>
    {entry.upstream_attempts && <UpstreamAttempts trace={{ attempts: entry.upstream_attempts, omitted: entry.upstream_attempts_omitted ?? 0 }} language={language} />}
    <section aria-labelledby={`${id}-dns`}><h3 id={`${id}-dns`}>{translate("views.ecsAndFlags", language)}</h3>
      <dl>
        <DetailRow label={translate("views.incomingEcs", language)}>{entry.incoming_ecs || none}</DetailRow>
        <DetailRow label={translate("views.outgoingEcs", language)}>{entry.outgoing_ecs || none}</DetailRow>
        <DetailRow label={translate("views.flags", language)}><span className="mono small">EDNS={Number(entry.edns)} · DO={Number(entry.dnssec_ok)} · CD={Number(entry.checking_disabled)} · RD={Number(entry.recursion_desired)}</span></DetailRow>
      </dl></section>
  </div>;
}
