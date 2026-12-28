import { useState } from "react";
import { ArrowDownLeft, ArrowUpRight, ChevronRight, Monitor, Plus, SquareTerminal, ArrowRightLeft, Shield, ShieldCheck } from "lucide-react";
import { count, modeText, t } from "./i18n";
import { TrafficChart } from "./Traffic";
import { bytes, rate, stateNames, toneOf, type Mapping, type Profile, type ProfileId, type Traffic } from "./types";

type Props = {
  profiles: Profile[];
  mappings: Mapping[];
  traffic: Traffic[];
  open: (id: ProfileId, tab?: "routes") => void;
  add: () => void;
};

// Align on the newest sample. Before a tunnel started it contributes nothing.
// A missing sample within a tunnel's history makes the sum unknown.
function aggregate(flows: Traffic[], seconds: number): Traffic["history"] {
  return Array.from({ length: seconds }, (_, i) => {
    let down = 0, up = 0, measured = false;
    for (const flow of flows) {
      const pair = flow.history.at(i - seconds);
      if (pair === null) return null;
      if (pair) {
        down += pair[0];
        up += pair[1];
        measured = true;
      }
    }
    return measured ? [down, up] : null;
  });
}

export function Overview({ profiles, traffic, mappings, open, add }: Props) {
  const [seconds, setSeconds] = useState(60);
  const [scope, setScope] = useState("");
  const [filter, setFilter] = useState("");
  const online = profiles.filter((profile) => profile.managed.state === "connected");
  const flows = traffic.filter((flow) => online.some((profile) => profile.id === flow.profile));
  const needle = filter.trim().toLowerCase();
  const visible = profiles.filter(({ name, gateway }) => !needle || [name, gateway].some((value) => value?.toLowerCase().includes(needle)));
  const groups = [
    { backend: "native", rows: visible.filter((p) => p.connection?.backend === "native") },
    { backend: "wsl", rows: visible.filter((p) => p.connection?.backend !== "native") },
  ];
  const rangeCounts = new Map<ProfileId, number>();
  for (const { profile } of mappings) rangeCounts.set(profile, (rangeCounts.get(profile) ?? 0) + 1);
  const byProfile = new Map(flows.map((flow) => [flow.profile, flow]));
  const source = online.find((profile) => profile.id === scope);
  const shown = source ? flows.filter((flow) => flow.profile === source.id) : flows;
  const complete = shown.length === (source ? 1 : online.length);
  const current = (direction: "down" | "up") => complete && shown.every((flow) => flow[direction] !== null)
    ? shown.reduce((total, flow) => total + (flow[direction] ?? 0), 0) : null;
  const tone = source ? toneOf(source.id) : "combined";
  return (
    <>
      <header className="page-head">
        <div>
          <h1>{t("Overview")}</h1>
          <p className="quiet">{t("{online} of {total} online", { online: online.length, total: profiles.length })}
            {" · "}{count(mappings.length, "{n} range", "{n} ranges")}</p>
        </div>
        <button className="action" onClick={add}><Plus size={16} />{t("Add a VPN")}</button>
      </header>
      <div className="stack">
        {online.length > 0 && <section className="panel bandwidth">
          <div className="traffic-head">
            <h2>{t("Traffic")}</h2>
            <select aria-label={t("Traffic source")} value={source?.id ?? ""} onChange={(event) => setScope(event.target.value)}>
              <option value="">{t("Combined traffic")}</option>
              {online.map((profile) => <option key={profile.id} value={profile.id}>{profile.name}</option>)}
            </select>
            <div className="choice">
              {[60, 300].map((span) => <button key={span} className={seconds === span ? "on" : ""}
                aria-pressed={seconds === span} onClick={() => setSeconds(span)}>{span / 60} min</button>)}
            </div>
          </div>
          <div className="totals">
            <span><ArrowDownLeft className={tone} size={16} />{t("Download")} <strong>{rate(current("down"))}</strong></span>
            <span><ArrowUpRight className="upload" size={16} />{t("Upload")} <strong>{rate(current("up"))}</strong></span>
            <span><ArrowRightLeft size={15} />{t("Transferred")} <strong>{complete ? bytes(shown.reduce((sum, flow) => sum + flow.totalDown + flow.totalUp, 0)) : "–"}</strong></span>
          </div>
          <TrafficChart history={complete ? aggregate(shown, seconds) : []} tone={tone} seconds={seconds} legend={false} />
          {shown.some((flow) => !flow.healthy) && <p className="warn">{t("No samples for a few seconds. The tunnel may be stuck.")}</p>}
        </section>}

        <section className="panel topology">
          <div className="traffic-head">
            <h2>{t("Network topology")}</h2>
            {(profiles.length > 4 || filter) && (
              <input type="search" aria-label={t("Filter VPNs")} placeholder={t("Filter VPNs")}
                value={filter} onChange={(event) => setFilter(event.target.value)} />
            )}
          </div>
          {!visible.length ? <p className="quiet">{t("No matching VPNs.")}</p> : (
            <div className="branches">
              <div className="computer"><Monitor size={24} />Windows</div>
              <div className="paths">
                {groups.map(({ backend, rows }) => rows.length > 0 && (
                  <div className={`path ${backend}`} key={backend} role="group"
                    aria-label={backend === "wsl" ? t("WSL 2") : t("Native Windows")}>
                    {backend === "wsl" && <div className="computer"><SquareTerminal size={23} />{t("WSL 2")}</div>}
                    <div className="tunnels">
                      {rows.map(({ id, name, managed, externalLabel, gateway }) => {
                        const flow = byProfile.get(id);
                        const speed = (flow?.down ?? 0) + (flow?.up ?? 0);
                        const status = managed.prompt ? t("Needs input") : externalLabel || t(stateNames[managed.state]);
                        const connected = managed.state === "connected";
                        return (
                          <div className={"branch " + toneOf(id)} key={id}>
                            <i aria-hidden className={speed > 0 ? speed > 1000000 ? "stream fast" : "stream" : ""} />
                            <button className="branch-session" title={name + " · " + gateway} onClick={() => open(id)}>
                              <span className="tunnel-icon">{connected ? <ShieldCheck size={18} /> : <Shield size={18} />}</span>
                              <span className="branch-name"><b>{name}</b>
                                <small>{status}{connected && managed.mode && " · " + modeText(managed.mode)}</small>
                              </span>
                              {flow && <span className="flow-speed">↓ {rate(flow.down)}<br />↑ {rate(flow.up)}</span>}
                            </button>
                            <button className="branch-routes" title={t("Routes") + " · " + name}
                              onClick={() => open(id, "routes")}>
                              {count(rangeCounts.get(id) ?? 0, "{n} range", "{n} ranges")} <ChevronRight size={14} />
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>
    </>
  );
}

