import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { ArrowUpRight, ChevronDown, Waypoints } from "lucide-react";
import { InspectionView, useInspection } from "./Destinations";
import { useCallback, useEffect, useState } from "react";
import { modeText, t, tr } from "./i18n";
import { Sparkline } from "./Traffic";
import { duration, rate, stateNames, toneOf, type OverviewRow, type Recent, type Traffic } from "./types";


/** The notification area dashboard: every connection with its state, rates and the last minute. */
export function TrayWindow({ enabled }: { enabled: boolean }) {
  const [recent, setRecent] = useState<Recent[]>([]);
  const [pending, setPending] = useState(false);
  const [selected, setSelected] = useState("");
  const perform = useCallback(async (_name: string, operation: () => Promise<void>) => {
    setPending(true);
    setError("");
    try { await operation(); }
    catch (reason) { setError(tr(String(reason))); }
    finally { setPending(false); }
  }, []);
  const { result, inspect, change, clear } = useInspection(perform);
  const [rows, setRows] = useState<OverviewRow[]>([]);
  const [traffic, setTraffic] = useState<Traffic[]>([]);
  const [error, setError] = useState("");
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    let disposed = false;
    const load = async () => {
      try {
        const [profiles, flows, destinations] = await Promise.all([
          invoke<OverviewRow[]>("overview"), invoke<Traffic[]>("traffic"),
          enabled ? invoke<Recent[]>("recent_destinations") : [],
        ]);
        if (disposed) return;
        setNow(Date.now());
        setRows(profiles);
        setTraffic(flows);
        setRecent(destinations.slice(0, 5));
        if (!profiles.some((row) => row.session.state === "connected")) {
          setSelected("");
          clear();
        }
      } catch (reason) { setError(tr(String(reason))); }
    };
    void load();
    const timer = window.setInterval(() => { if (document.hasFocus()) void load(); }, 1000);
    const saved = listen("preferences", () => window.location.reload());
    const key = (event: KeyboardEvent) => event.key === "Escape" && void invoke("hide_dashboard");
    const reset = () => { setSelected(""); setRecent([]); setError(""); clear(); };
    window.addEventListener("keydown", key);
    window.addEventListener("focus", load);
    window.addEventListener("blur", reset);
    return () => {
      disposed = true;
      window.clearInterval(timer);
      void saved.then((stop) => stop());
      window.removeEventListener("keydown", key);
      window.removeEventListener("focus", load);
      window.removeEventListener("blur", reset);
    };
  }, [enabled]);
  const act = (operation: Promise<unknown>) => void operation.catch((reason) => setError(tr(String(reason))));
  const online = rows.filter((row) => row.session.state === "connected").length;
  const asking = rows.filter((row) => row.session.prompt).length;
  const busy = rows.filter((row) => row.session.state === "starting" || row.session.state === "stopping").length;
  const failed = rows.filter((row) => row.session.state === "failed").length;
  const summary = [
    online && t("{n} online", { n: online }), busy && t("{n} changing", { n: busy }), asking && t("{n} need input", { n: asking }),
    failed && t("{n} failed", { n: failed }),
  ].filter(Boolean).join(" · ") || t("All offline");
  return (
    <div className="tray">
      <header className="tray-head">
        <span className="brand"><Waypoints size={20} /><span>VPN<b>Mosaic</b></span></span>
        <span className={"tray-summary" + (asking ? " hot" : failed ? " bad" : "")}>{summary}</span>
      </header>
      <div className="tray-body" hidden={Boolean(selected && online)}>
      {error && <p className="alert">{error}</p>}
      <ul className="tray-list">
        {rows.map((row) => {
          const { session } = row;
          const flow = traffic.find((entry) => entry.profile === row.profile);
          const live = Boolean(session.reconnect) || session.state === "starting" || session.state === "connected" || session.state === "stopping";
          const stuck = session.state === "connected" && flow && !flow.healthy;
          return (
            <li key={row.profile} className="tray-row">
              <i className={`led ${session.state}${session.prompt ? " ask" : ""}`} />
              <div className="tray-main">
                <button className="tray-name" title={row.name} onClick={() => act(invoke("show_profile", { profile: row.profile, connect: false }))}>
                  <span className={`chip ${toneOf(row.profile)}`} aria-hidden="true" />{row.name}
                </button>
                <div className="tray-state">
                  {session.prompt ? t("Needs input") : stuck ? <span className="warn">{t("Not responding")}</span> : session.reconnect ? t("Reconnecting") : t(stateNames[session.state])}
                  {session.state === "connected" && session.mode && ` · ${modeText(session.mode)}`}
                  {flow?.connectedSince && session.state === "connected" && ` · ${duration(now / 1000 - flow.connectedSince)}`}
                </div>
                {session.state === "connected" && flow && (
                  <>
                    <Sparkline history={flow.history} seconds={60} tone={toneOf(row.profile)} height={26} />
                    <div className="tray-rates"><span>↓ {rate(flow.down)}</span><span>↑ {rate(flow.up)}</span></div>
                  </>
                )}
              </div>
              <div className="tray-actions">
                {session.prompt ? (
                  <button className="action small" onClick={() => act(invoke("show_profile", { profile: row.profile, connect: false }))}>{t("Answer")}</button>
                ) : live ? (
                  <button className="ghost" disabled={session.state === "stopping"}
                    onClick={() => act(invoke("disconnect", { profile: row.profile }))}>{t(session.reconnect ? "Cancel" : "Disconnect")}</button>
                ) : (
                  <button className="ghost" onClick={() => act(invoke("show_profile", { profile: row.profile, connect: true }))}>
                    {t(session.state === "failed" ? "Retry" : "Connect")}
                  </button>
                )}
              </div>
            </li>
          );
        })}
        {!rows.length && <li className="quiet tray-empty">{t("No connections yet.")}</li>}
      </ul>
      {enabled && online > 0 && <section className="tray-recent">
        <h2>{t("Recent destinations")}<span className="quiet">5 min</span></h2>
        {!recent.length && !selected && <p className="quiet">{t("Nothing yet.")}</p>}
        {recent.map((row) => (
          <div className="destination-row" key={row.address}>
            <div title={row.address}>
              <b>{row.name || row.address}</b>
              <span>{row.application} · {row.via ? rows.find((item) => item.profile === row.via)?.name ?? row.via : t("Direct")}</span>
            </div>
            <button className="ghost" disabled={pending} aria-expanded={selected === row.address}
              onClick={() => {
                clear();
                if (selected === row.address) return setSelected("");
                setSelected(row.address);
                void perform("inspect", () => inspect(row.address));
              }}>
              {t("Route via")}<ChevronDown size={13} />
            </button>
          </div>
        ))}
      </section>}
      </div>
      {selected && online > 0 && <section className="tray-inspector">
        <div className="traffic-head"><h2>{recent.find((row) => row.address === selected)?.name || t("Route via")}</h2>
          <button className="link" onClick={() => { setSelected(""); clear(); setError(""); }}>{t("Close")}</button>
        </div>
        {error && <p className="alert">{error}</p>}
        {result && <InspectionView result={result} busy={pending} change={change}
          names={Object.fromEntries(rows.map((row) => [row.profile, row.name]))} />}
        {!result && !error && <p className="quiet">{t("Checking…")}</p>}
      </section>}
      <footer className="tray-foot">
        <button className="link" onClick={() => act(invoke("show_profile", { profile: null, connect: false }))}>{t("Open VPNMosaic")} <ArrowUpRight size={14} /></button>
        <button className="link" disabled={!rows.some((row) => row.session.state !== "idle" && row.session.state !== "failed")}
          onClick={() => act(invoke("disconnect_all"))}>{t("Disconnect all")}</button>
      </footer>
    </div>
  );
}
