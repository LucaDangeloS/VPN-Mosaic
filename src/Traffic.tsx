import { useId, useState } from "react";
import { t } from "./i18n";
import { bytes, duration, rate, type Traffic } from "./types";

/** Download (filled) and upload (line) over time. Missing samples break the line: a gap, not zero. */
export function Sparkline({ history, seconds = 60, tone, height = 36, scale, levels = [], marks = [] }: {
  history: Traffic["history"]; seconds?: number; tone: string; height?: number;
  /** Fixed top of the scale in bytes/s; otherwise the peak of the window. */
  scale?: number;
  /** Horizontal grid lines, in bytes/s. */
  levels?: number[];
  /** Vertical grid lines, in seconds ago. */
  marks?: number[];
}) {
  const fillId = useId();
  const samples = history.slice(-seconds);
  const padded: Traffic["history"] = [...Array(Math.max(0, seconds - samples.length)).fill(null), ...samples];
  const peak = scale ?? Math.max(1024, ...padded.map((sample) => (sample ? Math.max(sample[0], sample[1]) : 0)));
  const y = (value: number) => 100 - (value / peak) * (scale ? 100 : 94);
  const runs: [number, [number, number]][][] = [];
  padded.forEach((sample, index) => {
    if (!sample) return runs.push([]);
    if (!runs.length) runs.push([]);
    runs[runs.length - 1].push([index, sample]);
  });
  const filled = runs.filter((run) => run.length > 0);
  const step = (index: number) => (index / Math.max(1, seconds - 1)) * 100;
  const line = (run: [number, [number, number]][], which: 0 | 1) =>
    run.map(([index, sample]) => `${step(index).toFixed(2)},${y(sample[which]).toFixed(2)}`).join(" ");
  const last = samples.at(-1);
  return (
    <svg className={`spark ${tone}`} viewBox="0 0 100 100" preserveAspectRatio="none" style={{ height }} role="img"
      aria-label={t("Traffic, last {n} seconds: {down} down, {up} up", {
        n: seconds, down: rate(last ? last[0] : null), up: rate(last ? last[1] : null),
      })}>
      <defs>
        <linearGradient id={fillId} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" stopColor="currentColor" stopOpacity=".25" />
          <stop offset="1" stopColor="currentColor" stopOpacity=".025" />
        </linearGradient>
      </defs>
      {levels.map((level) => <line key={`l${level}`} className="spark-grid" x1="0" x2="100" y1={y(level)} y2={y(level)} />)}
      {marks.map((ago) => {
        const x = 100 - (ago / Math.max(1, seconds - 1)) * 100;
        return <line key={`m${ago}`} className="spark-grid" x1={x} x2={x} y1="0" y2="100" />;
      })}
      <line className="spark-base" x1="0" x2="100" y1="100" y2="100" />
      {filled.map((run, index) => run.length > 1 ? (
        <g key={index}>
          <polygon fill={`url(#${fillId})`} points={`${step(run[0][0])},100 ${line(run, 0)} ${step(run[run.length - 1][0])},100`} />
          <polyline className="spark-line" points={line(run, 0)} />
          <polyline className="spark-up" points={line(run, 1)} />
        </g>
      ) : (
        <line key={index} className="spark-line" x1={step(run[0][0])} x2={step(run[0][0])}
          y1={y(run[0][1][0])} y2={y(run[0][1][0])} strokeLinecap="round" />
      ))}
    </svg>
  );
}

/** The smallest 1, 2 or 5 × 10ⁿ bytes/s at or above the value: a scale top that reads easily. */
export function niceScale(value: number): number {
  const magnitude = 10 ** Math.floor(Math.log10(Math.max(value, 1000)));
  return [1, 2, 5, 10].map((step) => step * magnitude).find((top) => top >= value) ?? 10 * magnitude;
}

export function TrafficChart({ history, tone, seconds = 300, legend = true }: {
  history: Traffic["history"]; tone: string; seconds?: number; legend?: boolean;
}) {
  const [cursor, setCursor] = useState<number | null>(null);
  const age = Math.min(cursor ?? 0, seconds - 1);
  const sample = history.at(-1 - age);
  const time = age === 0 ? t("now") : t("{n} s ago", { n: age });
  const values = sample ? `↓ ${rate(sample[0])}   ↑ ${rate(sample[1])}` : t("No sample");
  const peak = Math.max(0, ...history.slice(-seconds).map((sample) => (sample ? Math.max(sample[0], sample[1]) : 0)));
  const top = niceScale(peak);
  const levels = [top / 4, top / 2, (3 * top) / 4, top];
  const marks = [1, 2, 3, 4].map((n) => n * seconds / 5);
  return (
    <div className="chart">
      <div className="chart-scale quiet">
        {[top, top / 2, 0].map((level) => <span key={level}>{rate(level)}</span>)}
      </div>
      <div className="plot" role="slider" tabIndex={0} aria-label={t("Traffic history")} aria-valuemin={1 - seconds}
        aria-valuemax={0} aria-valuenow={-age} aria-valuetext={time + " " + values}
        onFocus={() => setCursor(0)} onBlur={() => setCursor(null)}
        onKeyDown={(event) => {
          if (event.key === "Escape") return setCursor(null);
          if (event.key === "ArrowLeft") setCursor(Math.min(age + 1, seconds - 1));
          if (event.key === "ArrowRight") setCursor(Math.max(age - 1, 0));
          if (event.key === "Home") setCursor(seconds - 1);
          if (event.key === "End") setCursor(0);
        }}
        onPointerMove={(event) => {
          const rect = event.currentTarget.getBoundingClientRect();
          setCursor(Math.max(0, Math.round((rect.right - event.clientX) / rect.width * (seconds - 1))));
        }} onPointerLeave={() => setCursor(null)}>
        <Sparkline history={history} seconds={seconds} tone={tone} height={110} scale={top} levels={levels} marks={marks} />
        {cursor !== null && <div className="probe" style={{ right: `${age * 100 / (seconds - 1)}%` }}>
          <span className={age < seconds / 2 ? "align-left" : ""}>{time}<br />{values}</span>
        </div>}
      </div>
      <span />
      <div className="traffic-axis quiet">
        {[seconds, ...marks.slice().reverse()].map((n) => <span key={n}>{seconds === 60 ? "−" + n + " s" : t("-{n} min", { n: n / 60 })}</span>)}
        <span>{t("now")}</span>
      </div>
      <span />
      {legend && <div className="chart-legend quiet">
        <span><i className={`key-down ${tone}`} /> {t("Download")}</span>
        <span><i className="key-up" /> {t("Upload")}</span>
      </div>}
    </div>
  );
}

/** Session tab: rates, the last five minutes, totals and uptime. */
export function TrafficPanel({ traffic, tone, now }: { traffic: Traffic | undefined; tone: string; now: number }) {
  if (!traffic) return null;
  const uptime = traffic.connectedSince ? now / 1000 - traffic.connectedSince : null;
  return (
    <section className="panel traffic">
      <div className="traffic-head">
        <h2>{t("Traffic")}</h2>
        <span className="rates">
          <span title={t("Download")}>↓ {rate(traffic.down)}</span>
          <span title={t("Upload")}>↑ {rate(traffic.up)}</span>
        </span>
      </div>
      <TrafficChart history={traffic.history} tone={tone} />
      <dl className="facts">
        <dt>{t("This session")}</dt><dd>↓ {bytes(traffic.totalDown)} · ↑ {bytes(traffic.totalUp)}</dd>
        {uptime !== null && <><dt>{t("Connected for")}</dt><dd>{duration(uptime)}</dd></>}
        <dt>{t("Helper")}</dt>
        <dd>{traffic.healthy ? t("Reporting") : <span className="warn">{t("No samples for a few seconds. The tunnel may be stuck.")}</span>}</dd>
      </dl>
    </section>
  );
}
