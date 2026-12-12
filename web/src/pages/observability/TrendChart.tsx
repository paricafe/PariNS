import { useId, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { ChartNoAxesCombined } from "lucide-react";
import { formatDate, formatNumber, translate, type Language } from "../../i18n";
import "./observability.css";
import "./trend.css";
import { isolatedPoints, trendSeries, type HistorySample, type TrendKey, type TrendPoint } from "./metrics";

interface Trace { key: TrendKey; label: string; dash?: string; color: string }
const traces: readonly Trace[] = [
  { key: "requests", label: "views.tipRequests", color: "var(--primary)" },
  { key: "cache_hits", label: "views.tipCacheHits", dash: "8 5", color: "var(--primary-2)" },
  { key: "blocked", label: "views.tipBlocked", dash: "2 5", color: "var(--danger)" },
];
const allVisible: readonly TrendKey[] = [];

interface ChartProps {
  samples: readonly HistorySample[];
  hours: number;
  language: Language;
  end?: number;
  hiddenSeries?: readonly TrendKey[];
  custom?: boolean;
}

interface Gap { kind: "gap"; from: number; to: number; time: number }
type Stop = { kind: "point"; index: number; time: number } | Gap;

function stopsFor(points: readonly TrendPoint[]) {
  const stops: Stop[] = [];
  const gaps: Gap[] = [];
  let last = points[0]?.time;
  let interrupted = false;
  points.forEach((point, index) => {
    if (point.value === null) interrupted = true;
    if (point.value === null && index < points.length - 1) return;
    if (last < point.time && (interrupted || point.breakBefore)) {
      const gap: Gap = { kind: "gap", from: last, to: point.time, time: (last + point.time) / 2 };
      stops.push(gap);
      gaps.push(gap);
    }
    if (point.value !== null) stops.push({ kind: "point", index, time: point.time });
    last = point.time;
    interrupted = false;
  });
  return { stops, gaps };
}

function stopAt(stops: readonly Stop[], time: number, tolerance: number): Stop | null {
  let best: Stop | null = null;
  let gap: Gap | null = null;
  for (const stop of stops) {
    if (stop.kind === "gap" && stop.from <= time && time <= stop.to) gap = stop;
    if (stop.kind === "point" && (!best || Math.abs(stop.time - time) < Math.abs(best.time - time))) best = stop;
  }
  if (gap && (!best || Math.abs(best.time - time) > Math.min(tolerance, (gap.to - gap.from) / 4))) return gap;
  if (time < stops[0].time - tolerance || time > stops[stops.length - 1].time + tolerance) return null;
  return best;
}

function pathsFor(points: readonly TrendPoint[], x: (time: number) => number, y: (value: number) => number) {
  const runs: string[] = [];
  const areas: string[] = [];
  let run: string[] = [];
  let first = 0;
  let last = 0;
  const flush = () => {
    if (run.length > 1) {
      const line = run.join(" ");
      runs.push("M" + line);
      areas.push("M" + first + "," + y(0) + " L" + line + " L" + last + "," + y(0) + " Z");
    }
    run = [];
  };
  for (const point of points) {
    if (point.breakBefore || point.value === null) flush();
    if (point.value === null) continue;
    last = x(point.time);
    if (!run.length) first = last;
    run.push(last.toFixed(2) + "," + y(point.value).toFixed(2));
  }
  flush();
  return { line: runs.join(" "), area: areas.join(" "), isolated: isolatedPoints(points) };
}

function rate(value: number, language: Language) {
  return formatNumber(value, language, value > 0 && value < 1 ? { maximumSignificantDigits: 3 } : { maximumFractionDigits: 2 });
}

function plot({ samples, hours, language, end, hiddenSeries = allVisible }: ChartProps, width: number) {
  const now = end ?? Date.now();
  const start = now - hours * 3_600_000;
  const series = traces.flatMap((trace, index) => {
    if (hiddenSeries.includes(trace.key)) return [];
    const points = trendSeries(samples, trace.key, hours, now);
    const peak = Math.max(...points.map((point) => point.value ?? -1));
    return [{ ...trace, index, peak, points }];
  });
  const first = series[0];
  if (!first || first.peak < 0) return null;
  const height = width < 400 ? 206 : 244;
  const base = height - 40;
  const divisions = width < 400 ? 3 : 4;
  const step = (Math.max(...series.map((trace) => trace.peak)) || 1) / divisions;
  const power = 10 ** Math.floor(Math.log10(step));
  const interval = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find((factor) => factor * power >= step)! * power;
  const maximum = divisions * interval;
  const ticks = Array.from({ length: divisions + 1 }, (_, index) => {
    const value = index * interval;
    const label = formatNumber(value, language, { maximumSignificantDigits: 3, notation: value >= 1000 ? "compact" : "standard" });
    return { value, label };
  });
  const left = Math.max(width < 400 ? 42 : 58, ...ticks.map(({ label }) => label.length * 7.5 + 11));
  const right = width - 16;
  const x = (time: number) => left + (time - start) / (now - start) * (right - left);
  const y = (value: number) => base - value / maximum * (base - 30);
  const dated = hours >= 24;
  const columns = Math.max(1, Math.min(4, Math.floor((right - left) / (dated ? 124 : 65))));
  const dates = Array.from({ length: columns + 1 }, (_, index) => {
    const time = start + (now - start) * index / columns;
    const label = formatDate(time, language, { ...(dated ? { month: "numeric", day: "numeric" } : {}), hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
    return { time, label };
  });
  return {
    height, base, x, y, left, right, start, now, ticks, dates,
    ...stopsFor(first.points),
    series: series.map((trace) => ({ ...trace, ...pathsFor(trace.points, x, y) })),
  };
}

export function TrendChart({ samples, hours, language, end, hiddenSeries = allVisible, custom = false }: ChartProps) {
  const container = useRef<HTMLDivElement>(null);
  const svg = useRef<SVGSVGElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  const tipId = useId();
  const hintId = useId();
  const fillId = useId();
  const [width, setWidth] = useState(770);
  const [activeTime, setActiveTime] = useState<number | null>(null);
  const chart = useMemo(() => plot({ samples, hours, language, end, hiddenSeries }, width), [samples, hours, language, end, hiddenSeries, width]);
  const hasChart = chart !== null;
  const active = activeTime === null ? null : chart?.stops.find((stop) => stop.time === activeTime);
  useLayoutEffect(() => {
    const element = container.current;
    if (!element || typeof ResizeObserver === "undefined") return;
    const resize = () => setWidth(Math.max(220, element.clientWidth));
    const observer = new ResizeObserver(resize);
    observer.observe(element);
    resize();
    return () => observer.disconnect();
  }, [hasChart]);

  useLayoutEffect(() => {
    const element = tip.current;
    const box = container.current;
    if (!element || !box || !active || !chart) return;
    const center = chart.x(active.time) * box.clientWidth / width;
    const room = box.clientWidth - element.offsetWidth;
    const right = center + 12;
    const left = center - 12 - element.offsetWidth;
    const overlap = right > room && left < 0;
    element.style.left = Math.max(0, Math.min(room, right <= room ? right : left)) + "px";
    const high = active.kind === "point" && chart.series.some(({ points }) => chart.y(points[active.index].value!) < chart.base / 2);
    element.style.top = overlap && high ? chart.base - element.offsetHeight + "px" : "0";
  }, [chart, active, width]);

  if (!chart) return <p className="chart-empty"><ChartNoAxesCombined size={30} strokeWidth={1.5} aria-hidden="true" />{translate("views.chartEmpty", language)}</p>;

  const { height, base, x, y, left, right, start, now, ticks, dates, series, gaps, stops } = chart;
  const onPointer = (event: PointerEvent<SVGSVGElement>) => {
    const touch = event.pointerType === "touch";
    if (touch !== (event.type === "pointerdown")) return;
    const rect = svg.current?.getBoundingClientRect();
    if (!rect?.width) return;
    const viewX = (event.clientX - rect.left) * width / rect.width;
    const perPixel = (now - start) / (right - left);
    const stop = stopAt(stops, start + (viewX - left) * perPixel, (touch ? 18 : 8) * perPixel);
    setActiveTime(touch && stop === active ? null : stop?.time ?? null);
  };
  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") { if (active) { event.preventDefault(); setActiveTime(null); } return; }
    const current = active ? stops.indexOf(active) : -1;
    const next = event.key === "ArrowLeft" ? (current < 0 ? stops.length - 1 : Math.max(0, current - 1))
      : event.key === "ArrowRight" ? (current < 0 ? 0 : Math.min(stops.length - 1, current + 1))
        : event.key === "Home" ? 0 : event.key === "End" ? stops.length - 1 : null;
    if (next === null) return;
    event.preventDefault();
    setActiveTime(stops[next].time);
  };
  const time = (value: number) => formatDate(value, language, { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  const label = custom ? translate("views.trendLabelCustom", language, { from: time(start), to: time(now) })
    : hours === 1 ? translate("views.trendLabelOne", language) : translate("views.trendLabel", language, { hours });
  const peak = series[0];
  const stopped = active?.kind === "gap" && samples.some((sample) => !sample.running && sample.timestamp_ms >= active.from && sample.timestamp_ms <= active.to);

  return <div ref={container} className="trend-chart" tabIndex={0} role="group" aria-label={label}
    aria-describedby={active ? `${hintId} ${tipId}` : hintId} onKeyDown={onKeyDown} onBlur={() => setActiveTime(null)}>
    <p id={hintId} className="sr-only">{translate("views.chartKeys", language)}</p>
    <svg ref={svg} role="img" aria-label={label} viewBox={`0 0 ${width} ${height}`}
      className="trend-svg" onPointerMove={onPointer} onPointerDown={onPointer}
      onPointerLeave={(event) => { if (event.pointerType !== "touch") setActiveTime(null); }}>
      <defs><linearGradient id={fillId} x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor={peak.color} stopOpacity="0.2" /><stop offset="1" stopColor={peak.color} stopOpacity="0.02" /></linearGradient></defs>
      <g className="trend-axes" fill="var(--muted)" fontSize="12">
        <text x={left - 8} y="13" textAnchor="end" fontSize="11" fontWeight="600">QPS</text>
        {ticks.map(({ value, label }) => <g key={value}>
          <line x1={left} x2={right} y1={y(value)} y2={y(value)} stroke={value ? "var(--divider)" : "var(--control-border)"} strokeDasharray={value ? "4 4" : undefined} />
          <text x={left - 8} y={y(value) + 4} textAnchor="end">{label}</text>
        </g>)}
        {dates.map(({ time, label }, index) => <text key={time} x={x(time)} y={base + 24} textAnchor={index === 0 ? "start" : index === dates.length - 1 ? "end" : "middle"}>{label}</text>)}
      </g>
      {gaps.map(({ from, to }) => <rect key={from} className="trend-gap" data-active={active?.kind === "gap" && active.from === from || undefined} x={x(from)} y={30} width={Math.max(2, x(to) - x(from))} height={base - 30} />)}
      <path className="trend-area" d={peak.area} fill={`url(#${fillId})`} stroke="none" />
      {series.map((trace) => <g key={trace.key} stroke={trace.color} data-trace={trace.key}>
        <path className="trend-line" d={trace.line} fill="none" strokeWidth={trace.dash ? 2 : 2.4} strokeDasharray={trace.dash} strokeLinecap="round" strokeLinejoin="round" />
        {trace.isolated.map((point) => <circle key={point.time} cx={x(point.time)} cy={y(point.value!)} r="3" fill={trace.color} />)}
      </g>)}
      {active?.kind === "point" && <g className="trend-cursor" aria-hidden="true">
        <line x1={x(active.time)} x2={x(active.time)} y1={30} y2={base} />
        {series.map((trace) => <circle key={trace.key} cx={x(active.time)} cy={y(trace.points[active.index].value!)} r="4.5" fill={trace.color} />)}
      </g>}
    </svg>
    {active && <div ref={tip} id={tipId} role="tooltip" className="glass trend-tip">
      {active.kind === "gap"
        ? <><p className="trend-tip-time">{time(active.from)} – {time(active.to)}</p><p>{translate(stopped ? "views.chartGap" : "views.chartInterrupted", language)}</p></>
        : <><p className="trend-tip-time">{time(active.time)}</p>
          <dl>{series.map((trace) => <div key={trace.key} data-series={trace.index}>
            <dt>{translate(trace.label, language)}</dt>
            <dd>{rate(trace.points[active.index].value!, language)}</dd>
          </div>)}</dl></>}
    </div>}
    <p className="muted small trend-peak">{translate(peak.key === "requests" ? "views.trendSummary" : "views.seriesPeak", language, {
      series: translate(peak.label, language), peak: rate(peak.peak, language),
    })}</p>
  </div>;
}
