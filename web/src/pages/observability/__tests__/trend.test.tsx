// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { TrendChart } from "../TrendChart";
import type { HistorySample } from "../metrics";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const now = Date.UTC(2026, 9, 16, 12, 0);
const minute = 60_000;
const sample = (minutesAgo: number, requests: number, generation = 1, running = true): HistorySample => ({
  timestamp_ms: now - minutesAgo * minute, elapsed_seconds: 60, running, generation, requests, cache_hits: requests / 2, blocked: requests / 4,
});
const samples = [sample(50, 60), sample(49, 120), sample(48, 0, 1, false), sample(30, 180, 2), sample(29, 240, 2)];
const xFor = (minutesAgo: number) => 58 + (60 - minutesAgo) / 60 * 696;

function mount() {
  vi.spyOn(SVGElement.prototype, 'getBoundingClientRect').mockReturnValue({ left: 0, top: 0, width: 770, height: 244, right: 770, bottom: 244, x: 0, y: 0, toJSON() {} } as DOMRect);
  render(<TrendChart samples={samples} hours={1} end={now} language="en" />);
  return { chart: screen.getByRole('group'), svg: screen.getByRole('img') };
}
const tip = () => screen.queryByRole('tooltip');

describe('TrendChart hover', () => {
  it('snaps to the nearest sample with a reference line and per-second values', () => {
    const { svg } = mount();
    fireEvent.pointerMove(svg, { clientX: xFor(49) - 4, pointerType: 'mouse' });
    expect(tip()?.textContent).toMatch(/Queries\/s\s*2/);
    expect(tip()?.textContent).toMatch(/Cache hits\/s\s*1/);
    expect(tip()?.textContent).toMatch(/Blocked\/s\s*0\.5/);
    const cursor = document.querySelector('.trend-cursor line')!;
    expect(Number(cursor.getAttribute('x1'))).toBeCloseTo(xFor(49));
    expect(document.querySelectorAll('.trend-cursor circle')).toHaveLength(3);
    fireEvent.pointerLeave(svg, { pointerType: 'mouse' });
    expect(tip()).toBeNull();
  });

  it('explains a span where the service was not running', () => {
    const { svg } = mount();
    fireEvent.pointerMove(svg, { clientX: xFor(40), pointerType: 'mouse' });
    expect(tip()?.textContent).toContain("The service wasn't running during this time");
    expect(document.querySelector('.trend-gap[data-active]')).toBeTruthy();
    expect(document.querySelector('.trend-cursor')).toBeNull();
  });

  it('allows a tap just inside a gap to select a nearby endpoint', () => {
    const { svg } = mount();
    fireEvent.pointerDown(svg, { clientX: xFor(49) + 5, pointerType: 'touch' });
    expect(tip()?.textContent).toMatch(/Queries\/s\s*2/);
    fireEvent.pointerDown(svg, { clientX: xFor(40), pointerType: 'touch' });
    expect(tip()?.textContent).toContain("wasn't running");
  });

  it('shows on tap without following touch moves', () => {
    const { svg } = mount();
    fireEvent.pointerMove(svg, { clientX: xFor(29), pointerType: 'touch' });
    expect(tip()).toBeNull();
    fireEvent.pointerDown(svg, { clientX: xFor(29), pointerType: 'touch' });
    expect(tip()?.textContent).toMatch(/Queries\/s\s*4/);
    fireEvent.pointerDown(svg, { clientX: xFor(29), pointerType: 'touch' });
    expect(tip()).toBeNull();
  });

  it('does not snap unsampled portions of the time window to a distant point', () => {
    const { svg } = mount();
    fireEvent.pointerMove(svg, { clientX: xFor(58), pointerType: 'mouse' });
    expect(tip()).toBeNull();
    fireEvent.pointerMove(svg, { clientX: xFor(5), pointerType: 'mouse' });
    expect(tip()).toBeNull();
  });

  it('keeps low rates legible on the scale, in the tooltip and in the peak', () => {
    render(<TrendChart samples={[sample(2, 0), sample(1, 1)]} hours={1} end={now} language="en" />);
    expect(screen.getByText('0.02')).toBeTruthy();
    expect(screen.getByText('Peak 0.0167 queries/s')).toBeTruthy();
    fireEvent.keyDown(screen.getByRole('group'), { key: 'End' });
    expect(tip()?.textContent).toContain('0.0167');
    expect(tip()?.textContent).toContain('0.00417');
  });

  it('rescales around the remaining series and retains its identity', () => {
    render(<TrendChart samples={samples} hours={1} end={now} language="en" hiddenSeries={['requests', 'cache_hits']} />);
    fireEvent.keyDown(screen.getByRole('group'), { key: 'End' });
    expect(tip()?.textContent).toMatch(/Blocked\/s\s*1/);
    expect(tip()?.textContent).not.toContain('Queries/s');
    expect(screen.getByText('Blocked/s · Peak 1')).toBeTruthy();
    expect(document.querySelectorAll('.trend-cursor circle')).toHaveLength(1);
    expect(document.querySelector('[data-trace="blocked"]')).toBeTruthy();
    expect(document.querySelector('[data-trace="requests"]')).toBeNull();
    expect(document.querySelector('.trend-cursor circle')?.getAttribute('cy')).toBe('30');
  });

  it('does not claim service downtime when the sampling epoch changed', () => {
    render(<TrendChart samples={[sample(2, 12), { ...sample(1, 3), totals_epoch: 2 }]} hours={1} end={now} language="en" />);
    const chart = screen.getByRole('group');
    fireEvent.keyDown(chart, { key: 'Home' });
    fireEvent.keyDown(chart, { key: 'ArrowRight' });
    expect(tip()?.textContent).toContain('Sampling was interrupted');
    expect(document.querySelector('.trend-area')?.getAttribute('d')).toBe('');
  });

  it('moves between points with the arrow keys and hides on Escape', () => {
    const { chart } = mount();
    expect(chart.tabIndex).toBe(0);
    fireEvent.keyDown(chart, { key: 'ArrowLeft' });
    expect(tip()?.textContent).toMatch(/Queries\/s\s*4/);
    expect(chart.getAttribute('aria-describedby')).toContain(tip()!.id);
    fireEvent.keyDown(chart, { key: 'ArrowLeft' });
    expect(tip()?.textContent).toMatch(/Queries\/s\s*3/);
    fireEvent.keyDown(chart, { key: 'ArrowLeft' });
    expect(tip()?.textContent).toContain("wasn't running");
    fireEvent.keyDown(chart, { key: 'ArrowLeft' });
    expect(tip()?.textContent).toMatch(/Queries\/s\s*2/);
    fireEvent.keyDown(chart, { key: 'ArrowRight' });
    expect(tip()?.textContent).toContain("wasn't running");
    fireEvent.keyDown(chart, { key: 'Escape' });
    expect(tip()).toBeNull();
  });
});
