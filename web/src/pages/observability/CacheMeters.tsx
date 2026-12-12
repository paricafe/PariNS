import { formatBytes, formatNumber, translate, type Language } from '../../i18n';
import type { CacheUsage } from './metrics';

export function CacheMeters({ cache, language }: { cache: CacheUsage; language: Language }) {
  const t = (key: string) => translate('views.' + key, language);
  const budgets = [
    ['entryBudget', cache.entries, cache.max_entries, formatNumber],
    ['byteBudget', cache.bytes, cache.max_bytes, formatBytes],
  ] as const;
  return <div className="usage-meters">{budgets.map(([key, used, max, format]) => {
    const ratio = max ? Math.min(1, used / max) : 0;
    const percent = formatNumber(ratio * 100, language, { maximumFractionDigits: 1 });
    return <div className="usage-meter" key={key}>
      <span className="small muted">{t(key)}</span>
      <div className="usage-figures num"><strong>{format(used, language)} <span className="muted">/ {format(max, language)}</span></strong>
        <span>{ratio > 0 && ratio < .001 ? '<0.1' : percent}%</span></div>
      <div className="usage-track" role="meter" aria-valuemin={0} aria-valuemax={max || 1} aria-valuenow={used} aria-label={t(key)}>
        <i style={{ transform: 'scaleX(' + ratio + ')' }} />
      </div>
    </div>;
  })}</div>;
}
