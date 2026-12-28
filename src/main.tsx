import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { AddressMap, blocksOf, type RangeAction } from "./AddressMap";
import { AboutDialog, DnsOrder, SettingsWindow, applyTheme, storedTheme, type DnsLevel, type Preferences } from "./Dialogs";
import { DestinationsPage } from "./Destinations";
import { count, modeText, resolve, setLanguage, t, tr } from "./i18n";
import { listen } from "@tauri-apps/api/event";
import { block, format, parse } from "./cidr";
import { TrafficPanel } from "./Traffic";
import { TrayWindow } from "./Tray";
import type {
  Authentication, Backend, Backends, CertificateReview, Learned, Mapping, OpenVpnSource, Origin, Profile, ProfileId, Session, Snapshot, State, Traffic, TunnelMode, VpnKind,
} from "./types";
import { rate, stateNames, toneOf, vpnKinds } from "./types";
import { Layers, Activity, Globe2, LayoutDashboard, Map, Radar, RefreshCw, Settings2, Shield, SlidersHorizontal, Waypoints } from "lucide-react";
import { Groups } from "./Groups";
import { Overview } from "./Overview";
import { Events, useEvents } from "./Events";
import "./style.css";

applyTheme(storedTheme());

type Tab = "session" | "routes" | "dns" | "settings" | "log";
type View = ProfileId | "overview" | "events" | "new" | "dns" | "destinations" | "groups" | `map:${string}`;
type Draft = {
  profile: ProfileId | null; kind: VpnKind; name: string; host: string; port: number; username: string; networks: string; excluded: string;
  authentication: Authentication; samlPort: number; autoDetect: boolean; keepAlive: boolean; rememberPassword: boolean; autoReconnect: boolean;
  backend: Backend;
  ovpn?: OpenVpnSource;
};

const modes: { id: TunnelMode; name: string; text: string }[] = [
  { id: "off", name: "Off", text: "Nothing. The VPN stays connected" },
  { id: "split", name: "Split", text: "Its ranges and domains only" },
  { id: "full", name: "Full", text: "All traffic and DNS" },
  { id: "learn", name: "Learn", text: "Full, and records what you use" },
];
const originNames: Record<Origin, string> = { manual: "yours", detected: "gateway", learned: "learned", session: "this session" };
const stateName = (state: State) => t(stateNames[state]);
const emptyDraft: Draft = {
  profile: null, kind: "fortinet", name: "", host: "", port: 443, username: "", networks: "", excluded: "", authentication: "password",
  samlPort: 8020, autoDetect: true, keepAlive: false, rememberPassword: false, autoReconnect: false, backend: "wsl",
};
/** Installed backends and the helper service, as the installer left them. */
let installed: Backends = { wsl: true, native: false, helper: false, preferred: "wsl" };
const words = (value: string) => value.split(/[\s,]+/).filter(Boolean);
const active = (state: State) => state === "starting" || state === "connected" || state === "stopping";
const kindOf = (kind: VpnKind | undefined) => vpnKinds.find((entry) => entry.id === (kind ?? "fortinet")) ?? vpnKinds[0];
const message = (error: unknown) => tr(error instanceof Error ? error.message : String(error));
const changeRange = (profile: ProfileId, action: RangeAction, cidr: string) => action === "deleteSession"
  ? invoke("route_via", { profile, action: "undo", address: cidr.replace(/\/32$/, "") })
  : invoke("edit_range", { profile, action, cidr });

function App() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [view, setView] = useState<View | null>(null);
  const [mapTarget, setMapTarget] = useState("");
  const [tab, setTab] = useState<Tab>("session");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [review, setReview] = useState<{ profile: ProfileId; detail: CertificateReview } | null>(null);
  // Members of a group still to connect. Kept here so it goes on while other pages are open.
  const [queue, setQueue] = useState<{ group: string; pending: ProfileId[] } | null>(null);
  const [learned, setLearned] = useState<Partial<Record<ProfileId, Learned>>>({});
  const [about, setAbout] = useState(false);
  const [traffic, setTraffic] = useState<Traffic[]>([]);
  const [recentEnabled, setRecentEnabled] = useState(true);
  const [now, setNow] = useState(Date.now());
  const [backends, setBackends] = useState<Backends>(installed);
  useEffect(() => {
    void invoke<Backends>("backends").then((found) => { installed = found; setBackends(found); }).catch(() => undefined);
  }, []);
  useEffect(() => {
    const menu = listen<string>("menu", (event) => {
      if (event.payload === "about") return setAbout(true);
      void invoke("open_settings", { dark: document.documentElement.dataset.theme === "dark", title: t("Settings") });
    });
    // Saved in the Settings window: reload to apply the language and options everywhere.
    const saved = listen("preferences", () => window.location.reload());
    // Quit from the tray while VPNs are connected.
    const quit = listen<number>("confirm-quit", (event) => {
      if (window.confirm(t("Disconnect {n} and quit VPNMosaic?", { n: count(event.payload, "{n} VPN", "{n} VPNs") }))) {
        void invoke("quit", { disconnect: true });
      }
    });
    void invoke<Preferences>("preferences").then((preferences) => setRecentEnabled(preferences.recentDestinations)).catch(() => undefined);
    return () => { void menu.then((stop) => stop()); void saved.then((stop) => stop()); void quit.then((stop) => stop()); };
  }, []);

  const refresh = useCallback(async () => {
    const result = await invoke<Snapshot>("refresh");
    setSnapshot(result);
    setSessions(result.profiles.map((profile) => profile.managed));
  }, []);

  const perform = useCallback(async (name: string, operation: () => Promise<void>) => {
    setBusy(name);
    setError("");
    try {
      await operation();
    } catch (reason) {
      setError(message(reason));
    } finally {
      setBusy(null);
    }
  }, []);

  useEffect(() => { void perform("refresh", refresh); }, [perform, refresh]);

  // Session state is a cheap file read: poll fast while a tunnel changes state or asks for input.
  const transitioning = sessions.some((session) => session.state === "starting" || session.state === "stopping");
  useEffect(() => {
    const timer = window.setInterval(() => {
      void invoke<Session[]>("sessions").then(setSessions).catch(() => undefined);
    }, transitioning ? 400 : 2000);
    return () => window.clearInterval(timer);
  }, [transitioning]);

  // The plan changes when a session starts or ends, and while connected (learning, other VPNs).
  const stateKey = sessions.map((session) => session.profile + session.state + session.mode).join();
  useEffect(() => {
    const changed = listen("route-changed", () => void refresh().catch(() => undefined));
    return () => { void changed.then((stop) => stop()); };
  }, [refresh]);
  const previousKey = useRef("");
  useEffect(() => {
    const previous = previousKey.current;
    previousKey.current = stateKey;
    if (previous && previous !== stateKey && !sessions.some((session) => session.state === "starting")) {
      void refresh().catch(() => undefined);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stateKey]);
  const anyConnected = sessions.some((session) => session.state === "connected");
  useEffect(() => {
    if (!anyConnected) return;
    const timer = window.setInterval(() => void refresh().catch(() => undefined), 15000);
    return () => window.clearInterval(timer);
  }, [anyConnected, refresh]);
  useEffect(() => {
    if (!anyConnected) return setTraffic([]);
    const load = () => {
      setNow(Date.now());
      void invoke<Traffic[]>("traffic").then(setTraffic).catch(() => undefined);
    };
    load();
    const timer = window.setInterval(load, 1000);
    return () => window.clearInterval(timer);
  }, [anyConnected]);

  // Connect: checks the plan the user saw (or, from the tray, a fresh one) and the gateway certificate.
  const connectProfile = useCallback((id: ProfileId, preview: Mapping[] | null, approval?: string) => void perform(id, async () => {
    setReview(null);
    let planned = preview;
    let detail: CertificateReview | null;
    try {
      if (!planned) {
        const fresh = await invoke<Snapshot>("refresh");
        setSnapshot(fresh);
        setSessions(fresh.profiles.map((profile) => profile.managed));
        planned = fresh.mappings.filter((row) => row.profile === id);
      }
      detail = await invoke<CertificateReview | null>("connect", { profile: id, preview: planned, approval: approval ?? null });
    } catch (reason) {
      // Leaves the error on screen instead of going on with the group.
      setQueue(null);
      throw reason;
    }
    if (detail) {
      setReview({ profile: id, detail });
      setView(id);
      setTab("session");
    } else {
      setSessions(await invoke<Session[]>("sessions"));
    }
  }), [perform]);
  useEffect(() => {
    const open = listen<{ profile: ProfileId; connect: boolean }>("open-profile", (event) => {
      setView(event.payload.profile);
      setTab("session");
      if (event.payload.connect) connectProfile(event.payload.profile, null);
    });
    return () => { void open.then((stop) => stop()); };
  }, [connectProfile]);

  const profiles: Profile[] = (snapshot?.profiles ?? []).map((profile) => ({
    ...profile,
    managed: sessions.find((session) => session.profile === profile.id) ?? profile.managed,
  }));
  // The next member waits for whatever is in progress: a sign-in, a certificate review, another action.
  const settled = !busy && !review && !profiles.some(({ managed }) => managed.state === "starting" || managed.state === "stopping");
  useEffect(() => {
    if (!queue || !settled) return;
    const pending = queue.pending.filter((id) => profiles.some((profile) => profile.id === id && !profile.external && !active(profile.managed.state)));
    const [next, ...rest] = pending;
    setQueue(rest.length ? { ...queue, pending: rest } : null);
    if (next) connectProfile(next, null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queue, settled, connectProfile]);
  const names = Object.fromEntries(profiles.map((profile) => [profile.id, profile.name]));

  const journal = useEvents(profiles, snapshot?.mappings);
  const showMap = (cidr: string) => {
    const range = parse(cidr);
    setMapTarget(range ? format(range) : "");
    setView(range ? `map:${format(block(range))}` : "map:");
  };
  useEffect(() => { window.scrollTo(0, 0); }, [view, tab, error]);
  // New installs start with the form. Sign-in prompts take priority.
  const asking = profiles.find((profile) => profile.managed.prompt)?.id;
  useEffect(() => {
    if (asking) {
      setView(asking);
      setTab("session");
    }
  }, [asking]);
  useEffect(() => {
    if (!snapshot) return;
    if (!view || (view.startsWith("vpn") && !profiles.some((profile) => profile.id === view))) {
      setView(profiles.length ? "overview" : "new");
    }
  }, [snapshot, view, profiles]);

  const loadLearned = useCallback((profile: ProfileId) => {
    void invoke<Learned>("learned", { profile })
      .then((result) => setLearned((previous) => ({ ...previous, [profile]: result }))).catch(() => undefined);
  }, []);

  const blocks = snapshot ? blocksOf(snapshot.mappings, profiles) : [];
  // A block that no longer holds ranges (all removed): fall back to the first one left.
  useEffect(() => {
    if (view?.startsWith("map:") && view !== "map:" && snapshot && !blocks.some((entry) => `map:${entry.cidr}` === view)) {
      setView("map:");
    }
  }, [view, snapshot, blocks]);
  const editRange = (profile: ProfileId, action: RangeAction, cidr: string) => void perform("range", async () => {
    await changeRange(profile, action, cidr);
    await refresh();
    loadLearned(profile);
  });
  const reassign = (profile: ProfileId, original: string) => void perform("alias", async () => {
    await invoke("release_alias", { profile, original });
    await refresh();
  });
  const selected = profiles.find((profile) => profile.id === view);
  return (
    <div className="app">
      <nav className="rail" aria-label={t("Connections")}>
        <div className="brand"><Waypoints size={24} /><span>VPN<b>Mosaic</b></span></div>
        {snapshot && profiles.length > 0 && <div className="navigation">
          {([
            ["overview", LayoutDashboard, t("Overview")],
            ["groups", Layers, t("Groups")],
            ["destinations", Radar, t("Destinations")],
            ["map:", Map, t("All ranges")],
            ["dns", Globe2, t("DNS")],
            ["events", Activity, t("Events")],
          ] as const).map(([id, Icon, title]) => (
            <button key={id} aria-current={view === id ? "page" : undefined} onClick={() => { setMapTarget(""); setView(id); }}>
              <Icon size={17} />{title}
            </button>
          ))}
        </div>}
        <div className="rail-head">
          <p className="rail-label">{t("Connections")}</p>
          {snapshot && (
            <button className="ghost tiny add-button" onClick={() => setView("new")}
              title={snapshot.canAdd ? t("Add a VPN") : t("No connection slot is free.")}>{t("+ Add")}</button>
          )}
        </div>
        {profiles.map((profile) => (
          <button key={profile.id} title={profile.name} className={"channel" + (view === profile.id ? " on" : "")}
            onClick={() => { setView(profile.id); setTab("session"); }}>
            <i className={`led ${profile.external ? "connected" : profile.managed.state}${profile.managed.prompt ? " ask" : ""}`} />
            <span className="channel-name">
              <span className={`chip ${toneOf(profile.id)}`} aria-hidden="true" />
              {profile.name}<span className="kind-tag">{kindOf(profile.connection?.kind).short}</span>
            </span>
            <span className="channel-state">
              {profile.managed.prompt ? t("Needs input") : profile.external ? profile.externalLabel
                : profile.managed.reconnect ? t("Reconnecting")
                : stateName(profile.managed.state) + (profile.managed.mode && profile.managed.state === "connected"
                  ? ` · ${modeText(profile.managed.mode)}` : "")}
              {profile.managed.state === "connected" && !profile.managed.prompt && (() => {
                const flow = traffic.find((entry) => entry.profile === profile.id);
                return flow && flow.down !== null ? <> · <span style={{ whiteSpace: "nowrap" }}>↓{rate(flow.down)}</span></> : null;
              })()}
            </span>
          </button>
        ))}
        {blocks.length > 0 && <p className="rail-label">{t("Address map")}</p>}
        {blocks.map((entry) => (
          <button key={entry.cidr} className={"channel" + (view === `map:${entry.cidr}` ? " on" : "")} onClick={() => { setMapTarget(""); setView(`map:${entry.cidr}`); }}>
            <span className="block-icon"><Waypoints size={15} /></span>
            <span className="channel-name mono">{entry.cidr}</span>
            <span className="channel-state">{count(entry.count, "{n} range", "{n} ranges")}</span>
          </button>
        ))}
        {snapshot && snapshot.leftovers.length > 0 && (
          <div className="leftovers">
            <p><b>{t("Leftovers")}</b></p>
            <ul>{snapshot.leftovers.map((item) => <li key={item}>{item}</li>)}</ul>
            <button className="ghost" disabled={Boolean(busy)} onClick={() => void perform("leftovers", async () => {
              await invoke("clean_leftovers");
              await refresh();
            })}>{busy === "leftovers" ? t("Removing…") : t("Remove")}</button>
          </div>
        )}
        <div className="navigation rail-foot">
          <button disabled={Boolean(busy)} onClick={() => void perform("refresh", refresh)}>
            <RefreshCw size={16} />{busy === "refresh" ? t("Reading routes…") : t("Re-read routes")}
          </button>
          <button onClick={() => void perform("settings", () => invoke("open_settings", {
            dark: document.documentElement.dataset.theme === "dark", title: t("Settings"),
          }))}><Settings2 size={17} />{t("Settings")}</button>
        </div>
      </nav>

      <main>
        {(error || snapshot?.inventoryError) && <div className="alert" role="alert">{error || tr(snapshot?.inventoryError ?? "")}</div>}
        {view === "overview" && snapshot && profiles.length > 0 && (
          <Overview profiles={profiles} mappings={snapshot.mappings} traffic={traffic}
            add={() => setView("new")} open={(id, target) => { setTab(target ?? "session"); setView(id); }} />
        )}
        {view === "groups" && snapshot && (
          <Groups groups={snapshot.groups} profiles={profiles} busy={Boolean(busy)}
            queue={queue && { group: queue.group, waiting: queue.pending.length }}
            save={(groups) => perform("groups", async () => { await invoke("save_groups", { groups }); await refresh(); })}
            connect={(group) => { setReview(null); setQueue({ group: group.name, pending: group.members }); }} cancel={() => setQueue(null)}
            disconnect={(group) => {
              setQueue(null);
              void perform("group", async () => {
                for (const { id, managed } of profiles) {
                  if (group.members.includes(id) && (managed.reconnect || active(managed.state))) await invoke("disconnect", { profile: id });
                }
                setSessions(await invoke<Session[]>("sessions"));
              });
            }} open={(id) => { setTab("session"); setView(id); }} />
        )}
        {view === "events" && <Events {...journal} profiles={profiles} />}
        {view?.startsWith("map:") && snapshot && (
          <>
            <header className="page-head">
              <div><p className="eyebrow">{t("Address map")}</p><h1 className={view.slice(4) ? "mono" : undefined}>{view.slice(4) || t("All ranges")}</h1></div>
            </header>
            <AddressMap mappings={snapshot.mappings} routes={snapshot.routes} names={names} profiles={profiles}
              key={view + mapTarget} initialRange={mapTarget} only={view.slice(4) || undefined}
              busy={Boolean(busy)} onEdit={editRange} onReassign={reassign} />
          </>
        )}
        {view === "destinations" && snapshot && (
          <>
            <header className="page-head"><div><p className="eyebrow">{t("Network")}</p><h1>{t("Destinations")}</h1></div></header>
            <DestinationsPage profiles={profiles} mappings={snapshot.mappings} enabled={recentEnabled} busy={Boolean(busy)} perform={perform}
              showMap={showMap} />
          </>
        )}
        {view === "dns" && (
          <>
            <header className="page-head"><div><p className="eyebrow">{t("Network")}</p><h1>{t("DNS")}</h1></div></header>
            <DnsPage names={profiles.map((profile) => [profile.id, profile.name])} busy={Boolean(busy)} perform={perform} />
          </>
        )}
        {view === "new" && (
          <>
            <header className="page-head"><div><p className="eyebrow">{t("New connection")}</p><h1>{t("Add a VPN")}</h1></div></header>
            {snapshot && !snapshot.canAdd ? (
              <div className="stack">
                <p className="note">{tr("No connection slot is free. Remove a connection to add another.")}</p>
                {profiles.length > 0 && <div className="row">
                  <button className="ghost" onClick={() => setView(profiles[0].id)}>{t("Back")}</button>
                </div>}
              </div>
            ) : <ConnectionForm initial={{ ...emptyDraft, backend: backends.preferred }} busy={Boolean(busy)} onCancel={profiles.length ? () => setView("overview") : undefined}
              onSave={(draft) => void perform("save", async () => {
                await saveConnection(draft);
                await refresh();
                setView(null);
              })} />}
          </>
        )}
        {selected && (
          <ProfilePage key={selected.id} profile={selected} snapshot={snapshot!} tab={tab} setTab={setTab} busy={busy}
            perform={perform} refresh={refresh} review={review?.profile === selected.id ? review.detail : null}
            setReview={(detail) => setReview(detail ? { profile: selected.id, detail } : null)}
            connect={(preview, approval) => connectProfile(selected.id, preview, approval)}
            traffic={traffic.find((entry) => entry.profile === selected.id)} now={now}
            learned={learned[selected.id]} loadLearned={loadLearned} names={names}
            othersStarting={profiles.some((profile) => profile.managed.state === "starting" && profile.id !== selected.id)} />
        )}
      </main>
      {about && <AboutDialog onClose={() => setAbout(false)} />}
    </div>
  );
}

async function saveConnection(draft: Draft) {
  const { profile, networks, excluded, ...fields } = draft;
  await invoke("save_connection", { profile, connection: { ...fields, networks: words(networks), excluded: words(excluded) } });
}

function ProfilePage({ profile, snapshot, tab, setTab, busy, perform, refresh, review, setReview, connect: start, traffic, now, learned,
  loadLearned, names, othersStarting }: {
  profile: Profile; snapshot: Snapshot; tab: Tab; setTab: (tab: Tab) => void; busy: string | null;
  perform: (name: string, operation: () => Promise<void>) => Promise<void>; refresh: () => Promise<void>;
  review: CertificateReview | null; setReview: (detail: CertificateReview | null) => void;
  connect: (preview: Mapping[], approval?: string) => void; traffic: Traffic | undefined; now: number; learned: Learned | undefined;
  loadLearned: (profile: ProfileId) => void; names: Record<string, string>; othersStarting: boolean;
}) {
  const { id, managed } = profile;
  const mappings = snapshot.mappings.filter((row) => row.profile === id);
  const live = active(managed.state);
  const external = profile.external && !live;
  const canConnect = !snapshot.inventoryError && profile.connection && !profile.blocked && !review && !othersStarting
    && !mappings.some((row) => row.blocked) && !profile.dns.blocked;

  useEffect(() => { if (tab === "routes" || tab === "dns" || tab === "session") loadLearned(id); }, [tab, id, loadLearned]);
  useEffect(() => {
    if (managed.state !== "connected" || (tab !== "routes" && tab !== "dns")) return;
    const timer = window.setInterval(() => loadLearned(id), 5000);
    return () => window.clearInterval(timer);
  }, [managed.state, tab, id, loadLearned]);

  const connect = (approval?: string) => start(mappings, approval);

  const tabs: { id: Tab; name: string; badge?: string }[] = [
    { id: "session", name: t("Session"), badge: managed.prompt ? "!" : undefined },
    { id: "routes", name: t("Routes"), badge: String(mappings.length) },
    { id: "dns", name: t("DNS") },
    { id: "settings", name: t("Settings") },
    { id: "log", name: t("Log") },
  ];
  return (
    <>
      <header className="page-head">
        <div>
          <p className="eyebrow">
            <i className={`led ${external ? "connected" : managed.state}`} />
            {external ? profile.externalLabel : stateName(managed.state)}
            {managed.state === "connected" && managed.mode && <> · {managed.mode === "off" ? t("traffic off") : t("{mode} tunnel", { mode: t(modes.find((mode) => mode.id === managed.mode)?.name ?? "") })}</>}
          </p>
          <h1>{profile.name}</h1>
          <code className="quiet">{profile.gateway}</code>
        </div>
        {live ? (
          <button className="action off" disabled={managed.state === "stopping" || Boolean(busy)}
            onClick={() => void perform(id, async () => { await invoke("disconnect", { profile: id }); })}>{t("Disconnect")}</button>
        ) : (
          <button className="action" disabled={!canConnect || Boolean(busy)} onClick={() => connect()}>
            {busy === id ? t("Checking…") : t("Connect")}
          </button>
        )}
      </header>
      <div className="tabs" role="tablist">
        {tabs.map((entry) => (
          <button key={entry.id} role="tab" aria-selected={tab === entry.id} className={tab === entry.id ? "on" : ""}
            onClick={() => setTab(entry.id)}>
            {entry.name}{entry.badge && <span className={"badge" + (entry.badge === "!" ? " hot" : "")}>{entry.badge}</span>}
          </button>
        ))}
      </div>
      <div className="tab-body">
        {tab === "session" && <SessionTab profile={profile} mappings={mappings} review={review} busy={busy} perform={perform}
          connect={connect} setReview={setReview} learned={learned} openRoutes={() => setTab("routes")} traffic={traffic} now={now} />}
        {tab === "routes" && <RoutesTab profile={profile} snapshot={snapshot} mappings={mappings} learned={learned} busy={busy}
          names={names} sessionRule={(address, action) => void perform("route-via", async () => {
            await invoke("route_via", { profile: id, address, action });
            await refresh();
          })} edit={(action, cidr) => void perform("range", async () => {
            await changeRange(id, action, cidr);
            await refresh();
            loadLearned(id);
          })} reassign={(original) => void perform("alias", async () => {
            await invoke("release_alias", { profile: id, original });
            await refresh();
          })} />}
        {tab === "dns" && <DnsTab profile={profile} learned={learned} busy={busy} perform={perform} refresh={refresh}
          loadLearned={loadLearned} />}
        {tab === "settings" && profile.connection && (
          <>
            {live && <p className="note">{managed.state === "connected"
              ? t("Keep alive, reconnection, password saving and route overrides apply now. Disconnect to edit the rest.") : t("Disconnect to edit.")}</p>}
            <ConnectionForm busy={Boolean(busy) || (live && managed.state !== "connected")} locked={live} initial={{
              ...profile.connection, profile: id, kind: profile.connection.kind ?? "fortinet", networks: profile.connection.networks.join(", "),
              excluded: profile.connection.excluded.join(", "), keepAlive: Boolean(profile.connection.keepAlive),
              rememberPassword: Boolean(profile.connection.rememberPassword),
              autoReconnect: Boolean(profile.connection.autoReconnect), backend: profile.connection.backend ?? "wsl",
            }} onSave={(draft) => void perform("save", async () => { await saveConnection(draft); await refresh(); })} />
            {profile.savedPassword && (
              <p className="quiet">{t("A password is saved in Windows Credential Manager for this account.")}{" "}
                <button className="link" disabled={Boolean(busy)} onClick={() => void perform("forget", async () => {
                  await invoke("forget_password", { profile: id });
                  await refresh();
                })}>{t("Forget saved password")}</button></p>
            )}
            <section className="danger-zone">
              <h3>{t("Remove this connection")}</h3>
              <button className="ghost danger" disabled={live || Boolean(busy)} onClick={() => {
                if (!window.confirm(t("Remove {name} and everything saved for it?", { name: profile.name }))) return;
                void perform("delete", async () => { await invoke("delete_connection", { profile: id }); await refresh(); });
              }}>{t("Remove {name}", { name: profile.name })}</button>
            </section>
          </>
        )}
        {tab === "log" && <LogTab profile={profile} />}
      </div>
    </>
  );
}

function SessionTab({ profile, mappings, review, busy, perform, connect, setReview, learned, openRoutes, traffic, now }: {
  profile: Profile; mappings: Mapping[]; review: CertificateReview | null; busy: string | null;
  perform: (name: string, operation: () => Promise<void>) => Promise<void>; connect: (approval?: string) => void;
  setReview: (detail: CertificateReview | null) => void; learned: Learned | undefined; openRoutes: () => void;
  traffic: Traffic | undefined; now: number;
}) {
  const { id, managed } = profile;
  const [answer, setAnswer] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const promptText = managed.prompt?.text;
  useEffect(() => { setAnswer(""); input.current?.focus(); }, [promptText]);
  const direct = mappings.filter((row) => !row.alias).length;
  const translated = mappings.length - direct;
  const learnedCount = learned?.networks.length ?? 0;
  // The gateway pushed its own ranges and no default route: everything else would be dropped.
  const splitOnly = Boolean(profile.connection?.autoDetect && profile.detected && !profile.detected.fullTunnel
    && profile.detected.networks.length);
  const native = profile.connection?.backend === "native";

  function send(event: FormEvent) {
    event.preventDefault();
    const value = answer;
    setAnswer("");
    void perform("answer", async () => { await invoke("answer_prompt", { profile: id, value }); });
  }

  return (
    <div className="stack">
      {review && (
        <section className="panel certificate">
          <h2>{review.previousFingerprint ? t("The gateway certificate changed") : t("Check the gateway certificate")}</h2>
          <dl className="facts">
            <dt>{t("Subject")}</dt><dd>{review.certificate.subject}</dd>
            <dt>{t("Issuer")}</dt><dd>{review.certificate.issuer}</dd>
            <dt>{t("Expires")}</dt><dd>{review.certificate.expires}</dd>
            {review.previousFingerprint && <><dt>{t("Previous SHA-256")}</dt><dd><code>{review.previousFingerprint}</code></dd></>}
            <dt>{t("Presented SHA-256")}</dt><dd><code>{review.certificate.fingerprint}</code></dd>
          </dl>
          {!review.certificate.nameMatches && <p className="warn">{t("The certificate name differs from the gateway hostname.")}</p>}
          {!review.certificate.chainTrusted && <p className="warn">{t("Windows could not verify the certificate issuer.")}</p>}
          <div className="row">
            <button className="ghost" onClick={() => setReview(null)}>{t("Cancel")}</button>
            <button className="action small" onClick={() => connect(review.certificate.fingerprint)}>{t("Trust and connect")}</button>
          </div>
        </section>
      )}

      {managed.prompt && (
        <form className="panel prompt" onSubmit={send}>
          <label htmlFor="vpn-answer">{managed.prompt.text}</label>
          <div className="row">
            <input id="vpn-answer" ref={input} type={managed.prompt.secret ? "password" : "text"} autoComplete="off"
              spellCheck={false} value={answer} onChange={(event) => setAnswer(event.currentTarget.value)} autoFocus />
            <button className="action small" disabled={busy === "answer"}>{t("Send")}</button>
          </div>
        </form>
      )}

      {managed.detail && (active(managed.state) || managed.state === "failed") && (
        <p className={managed.state === "failed" ? "alert" : "status-line"}>{tr(managed.detail)}</p>
      )}
      {managed.reconnect && (
        <div className="note row" role="status">
          <span>{managed.reconnect.seconds === null
            ? t("Reconnecting, attempt {n} of {limit}.", { n: managed.reconnect.attempt, limit: managed.reconnect.limit })
            : t("The connection dropped. Attempt {n} of {limit} in {seconds} s.", {
              n: managed.reconnect.attempt, limit: managed.reconnect.limit, seconds: managed.reconnect.seconds })}</span>
          <button className="ghost" onClick={() => void perform("reconnect", () => invoke("disconnect", { profile: id }))}>{t("Stop reconnecting")}</button>
        </div>
      )}
      {managed.notice && <p className="note">{tr(managed.notice)}</p>}
      {profile.blocked && !active(managed.state) && <p className="note">{tr(profile.blocked)}</p>}
      {profile.connection && profile.connection.kind !== "openvpn" && !active(managed.state) && (
        <p className="quiet">
          <button className="link" onClick={() => void perform("portal", async () => {
            await invoke("open_portal", { profile: id, title: t("Change password") });
          })}>{t("Change password")}</button> · {t("Expired passwords are renewed on the gateway's portal.")}
        </p>
      )}

      {managed.state === "connected" && managed.mode && (
        <section className="panel">
          <h2>{t("What goes through {name}", { name: profile.name })}</h2>
          <div className="modes" role="radiogroup" aria-label={t("Tunnel mode")}>
            {modes.map((mode) => (
              <button key={mode.id} role="radio" aria-checked={managed.mode === mode.id}
                className={"mode" + (managed.mode === mode.id ? " on" : "")}
                disabled={Boolean(busy) || (splitOnly && (mode.id === "full" || mode.id === "learn")) || (native && mode.id === "learn")}
                onClick={() => managed.mode !== mode.id && void perform(id, async () => {
                  await invoke("set_tunnel_mode", { profile: id, mode: mode.id });
                })}>
                <b>{t(mode.name)}</b><span>{t(mode.text)}</span>
              </button>
            ))}
          </div>
          {splitOnly && <p className="quiet">{t("No internet route: Full and Learn are unavailable.")}</p>}
          {native && !splitOnly && <p className="quiet">{t("Learn mode needs the WSL 2 backend.")}</p>}
        </section>
      )}

      {managed.state === "connected" && <TrafficPanel traffic={traffic} tone={toneOf(id)} now={now} />}

      {profile.unrouted.length > 0 && (
        <p className="note">{t("Not routed by this VPN: {list}", { list: profile.unrouted.join(", ") })}</p>
      )}
      {profile.detected && profile.detected.servers.length > 0 && !profile.detected.suffixes.length && !profile.manualDns.suffixes.length && (
        <p className="note">{t("Gateway pushed no DNS domains.")}</p>
      )}
      {!native && profile.detected?.fullTunnel && !mappings.length && (
        <p className="note">{t("Full-tunnel gateway: no ranges pushed. Use Learn.")}</p>
      )}

      <dl className="facts panel session-facts">
        <dt>{t("Routes")}</dt>
        <dd>{mappings.length ? t("{n} direct", { n: direct }) + (translated ? " · " + t("{n} translated", { n: translated }) : "") : t("None")}
          {" "}<button className="link" onClick={openRoutes}>{t("View")}</button></dd>
        <dt>{t("Learned")}</dt><dd>{learnedCount ? count(learnedCount, "{n} range", "{n} ranges") : t("None")}</dd>
        <dt>{t("Split DNS")}</dt><dd>{profile.dns.suffixes.length ? profile.dns.suffixes.join(", ") : t("Off")}</dd>
        <dt>{t("Runs on")}</dt><dd>{native ? t("Native Windows") : t("WSL 2")}</dd>
        <dt>{t("Sign-in")}</dt><dd>{profile.connection?.ovpn?.password === false ? t("Client certificate") :
          profile.connection?.authentication === "saml" ? t("Browser (SAML)") : t("Password") + (profile.connection?.username ? ` · ${profile.connection.username}` : "")
          + (profile.savedPassword ? ` · ${t("saved")}` : "")}</dd>
      </dl>
    </div>
  );
}


function RoutesTab({ profile, snapshot, mappings, learned, busy, names, edit, reassign, sessionRule }: {
  profile: Profile; snapshot: Snapshot; mappings: Mapping[]; learned: Learned | undefined; busy: string | null;
  names: Record<string, string>; edit: (action: RangeAction, cidr: string) => void; reassign: (original: string) => void;
  sessionRule: (address: string, action: "save") => void;
}) {
  const manual = profile.connection?.networks ?? [];
  const excluded = profile.connection?.excluded ?? [];
  return (
    <div className="stack">
      <AddressMap mappings={snapshot.mappings} routes={snapshot.routes} names={names} profiles={snapshot.profiles} focus={profile.id}
        busy={Boolean(busy)} onEdit={(_, action, cidr) => edit(action, cidr)} onReassign={(_, original) => reassign(original)} />

      <section className="panel">
        <h2>{t("Ranges in use")}</h2>
        {mappings.length ? (
          <table>
            <thead><tr><th>{t("Range")}</th><th>{t("From")}</th><th>{t("Reach it at")}</th><th>{t("Notes")}</th></tr></thead>
            <tbody>{mappings.map((row) => (
              <tr key={row.original}>
                <td><code>{row.original}</code></td>
                <td><span className={"tag " + row.origin}>{t(originNames[row.origin])}</span></td>
                <td>{row.alias ? <code className="alias">{row.alias}</code> : <span className="quiet">{t("same address")}</span>}</td>
                <td>
                  {row.conflicts.length > 0 && <span className="quiet">{t("Clashes with {list}", { list: row.conflicts.join(", ") })}</span>}
                  {row.origin === "session" && <button className="link danger" disabled={Boolean(busy)}
                    onClick={() => edit("deleteSession", row.original)}>{t("Delete mapping")}</button>}
                  {row.blocked && <><span className="warn">{tr(row.blocked)}</span>{" "}
                    {row.alias && <button className="link" disabled={Boolean(busy)} onClick={() => reassign(row.original)}>{t("Pick a new alias")}</button>}</>}
                </td>
              </tr>
            ))}</tbody>
          </table>
        ) : <p className="quiet">{t("None.")}</p>}
      </section>

      <section className="panel">
        <h2>{t("Learned")}</h2>
        {learned?.networks.length ? (
          <ul className="list">{learned.networks.map((row) => (
            <li key={row.cidr} title={row.hosts.join(", ")}>
              <code>{row.cidr}</code><span className="quiet">{count(row.hits, "{n} hit", "{n} hits")} · {row.hosts.slice(0, 3).join(", ")}</span>
              <span className="row end">
                <button className="link" disabled={Boolean(busy)} onClick={() => edit("pin", row.cidr)}>{t("Keep")}</button>
                <button className="link" disabled={Boolean(busy)} onClick={() => edit("exclude", row.cidr)}>{t("Exclude")}</button>
              </span>
            </li>
          ))}</ul>
        ) : <p className="quiet">{t("Nothing yet.")}</p>}
      </section>

      <section className="panel">
        <h2>{t("Overrides")}</h2>
        <ul className="list">
          {manual.map((cidr) => (
            <li key={"m" + cidr}><code>{cidr}</code><span className="tag manual">{t("always")}</span>
              <span className="row end"><button className="link" disabled={Boolean(busy)} onClick={() => edit("unpin", cidr)}>{t("Remove")}</button></span></li>
          ))}
          {excluded.map((cidr) => (
            <li key={"x" + cidr}><code>{cidr}</code><span className="tag excluded">{t("never")}</span>
              <span className="row end"><button className="link" disabled={Boolean(busy)} onClick={() => edit("unexclude", cidr)}>{t("Remove")}</button></span></li>
          ))}
          {profile.sessionNetworks.map((cidr) => (
            <li key={"s" + cidr}><code>{cidr}</code><span className="tag session">{t("this session")}</span>
              <span className="row end">
                <button className="link" disabled={Boolean(busy)} onClick={() => sessionRule(cidr.replace(/\/32$/, ""), "save")}>{t("Save permanently")}</button>
                <button className="link danger" disabled={Boolean(busy)} onClick={() => edit("deleteSession", cidr)}>{t("Delete mapping")}</button>
              </span></li>
          ))}
          {profile.sessionExcluded.map((cidr) => (
            <li key={"d" + cidr}><code>{cidr}</code><span className="tag excluded">{t("direct this session")}</span>
              <span className="row end">
                <button className="link" disabled={Boolean(busy)} onClick={() => sessionRule(cidr.replace(/\/32$/, ""), "save")}>{t("Save permanently")}</button>
                <button className="link danger" disabled={Boolean(busy)} onClick={() => edit("deleteSession", cidr)}>{t("Delete mapping")}</button>
              </span></li>
          ))}
          {!manual.length && !excluded.length && !profile.sessionNetworks.length && !profile.sessionExcluded.length
            && <li className="quiet">{t("None.")}</li>}
        </ul>
      </section>
    </div>
  );
}

function DnsTab({ profile, learned, busy, perform, refresh, loadLearned }: {
  profile: Profile; learned: Learned | undefined; busy: string | null;
  perform: (name: string, operation: () => Promise<void>) => Promise<void>; refresh: () => Promise<void>;
  loadLearned: (profile: ProfileId) => void;
}) {
  const { id } = profile;
  const [suffixes, setSuffixes] = useState(profile.manualDns.suffixes.join(", "));
  const [servers, setServers] = useState(profile.manualDns.servers.join(", "));
  const [skipped, setSkipped] = useState<Set<string>>(new Set());
  const live = active(profile.managed.state);
  const offered = (learned?.suffixes ?? []).filter((row) => !skipped.has(row.suffix));
  return (
    <div className="stack">
      <dl className="facts">
        <dt>{t("Domains")}</dt><dd>{profile.dns.suffixes.length ? profile.dns.suffixes.join(", ") : t("None")}</dd>
        <dt>{t("VPN servers")}</dt><dd>{profile.dns.servers.length ? profile.dns.servers.join(", ") : t("None")}</dd>
        <dt>{t("Relay address")}</dt><dd>{profile.dns.address ? <code>{profile.dns.address}</code> : t("Not needed")}</dd>
        {profile.detected && <><dt>{t("From gateway")}</dt><dd>{[...profile.detected.suffixes, ...profile.detected.servers].join(", ") || t("Nothing yet")}</dd></>}
      </dl>
      {profile.dns.blocked && (
        <p className="alert">{tr(profile.dns.blocked)}{" "}
          <button className="link" disabled={Boolean(busy) || live} onClick={() => void perform("alias", async () => {
            await invoke("release_alias", { profile: id, original: "dns-resolver" });
            await refresh();
          })}>{t("Pick a new relay address")}</button></p>
      )}

      {(learned?.suffixes.length ?? 0) > 0 && (
        <section className="panel">
          <h2>{t("Seen on this VPN")}</h2>
          <ul className="list">{learned!.suffixes.map((row) => (
            <li key={row.suffix} title={row.names.join(", ")}>
              <label className="check"><input type="checkbox" checked={!skipped.has(row.suffix)} onChange={() => setSkipped((previous) => {
                const next = new Set(previous);
                if (!next.delete(row.suffix)) next.add(row.suffix);
                return next;
              })} /><code>{row.suffix}</code></label>
              <span className="quiet">{row.names.slice(0, 3).join(", ")}</span>
            </li>
          ))}</ul>
          <button className="action small" disabled={!offered.length || Boolean(busy)} onClick={() => void perform("suffixes", async () => {
            await invoke("accept_suffixes", { profile: id, suffixes: offered.map((row) => row.suffix) });
            loadLearned(id);
            await refresh();
          })}>{t("Add {count}", { count: count(offered.length, "{n} domain", "{n} domains") })}</button>
        </section>
      )}

      <form className="panel form" onSubmit={(event) => {
        event.preventDefault();
        void perform("dns", async () => {
          await invoke("save_dns", { profile: id, suffixes: words(suffixes), servers: words(servers) });
          await refresh();
        });
      }}>
        <h2>{t("Manual")}</h2>
        <Field label={t("Domains")}>
          <input value={suffixes} placeholder="corp.example" spellCheck={false} disabled={live}
            onChange={(event) => setSuffixes(event.currentTarget.value)} />
        </Field>
        <Field label={t("DNS servers")}>
          <input value={servers} placeholder="192.0.2.53" spellCheck={false} disabled={live}
            onChange={(event) => setServers(event.currentTarget.value)} />
        </Field>
        <div className="row"><button className="action small" disabled={Boolean(busy) || live}>{t("Save DNS")}</button>
</div>
      </form>
    </div>
  );
}

/** App-wide DNS: the order VPNs are asked for names no VPN domain covers. Saved on every change. */
function DnsPage({ names, busy, perform }: {
  names: [ProfileId, string][]; busy: boolean; perform: (name: string, operation: () => Promise<void>) => Promise<void>;
}) {
  const [levels, setLevels] = useState<DnsLevel[] | null>(null);
  useEffect(() => {
    void invoke<Preferences>("preferences").then((preferences) => setLevels(preferences.dnsOrder)).catch(() => undefined);
  }, []);
  function change(next: DnsLevel[]) {
    const previous = levels;
    setLevels(next);
    void perform("dns-order", async () => {
      try {
        await invoke("save_dns_order", { order: next });
      } catch (reason) {
        setLevels(previous);
        throw reason;
      }
    });
  }
  return (
    <div className="stack">
      <section className="panel">
        {levels ? <DnsOrder levels={levels} names={names} disabled={busy} onChange={change} /> : <p className="quiet">…</p>}
      </section>
      <p className="quiet">{t("Hosts file entries always come first.")}</p>
    </div>
  );
}

function LogTab({ profile }: { profile: Profile }) {
  const [text, setText] = useState("");
  const end = useRef<HTMLPreElement>(null);
  const running = active(profile.managed.state);
  useEffect(() => {
    const load = () => void invoke<string>("session_log", { profile: profile.id }).then(setText).catch(() => undefined);
    load();
    if (!running) return;
    const timer = window.setInterval(load, 1000);
    return () => window.clearInterval(timer);
  }, [profile.id, running]);
  useEffect(() => { end.current?.scrollTo({ top: end.current.scrollHeight }); }, [text]);
  return (
    <div className="stack">
      <pre className="log" ref={end}>{text || t("No output yet.")}</pre>
    </div>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="field"><span className="field-label">{label}</span>{children}{hint && <span className="quiet">{hint}</span>}</label>
  );
}

function ConnectionForm({ initial, busy, locked = false, onSave, onCancel }: {
  /** locked: connected; only the live options and the route overrides stay editable. */
  initial: Draft; busy: boolean; locked?: boolean; onSave: (draft: Draft) => void; onCancel?: () => void;
}) {
  const [draft, setDraft] = useState(initial);
  const set = (change: Partial<Draft>) => setDraft((previous) => ({ ...previous, ...change }));
  const [picking, setPicking] = useState(false);
  const [importError, setImportError] = useState("");
  const fixed = busy || locked || picking;
  const openvpn = draft.kind === "openvpn";
  async function pickProfile() {
    setPicking(true);
    setImportError("");
    try {
      const imported = await invoke<{ source: OpenVpnSource; host: string; port: number } | null>("import_openvpn");
      if (!imported) return;
      const { source, host, port } = imported;
      set({ ovpn: source, host, port, authentication: "password", username: "", rememberPassword: false,
        name: draft.name || source.path.split(/[\\/]/).pop()!.replace(/\.ovpn$/i, "") });
    } catch (error) { setImportError(message(error)); }
    finally { setPicking(false); }
  }
  return (
    <form className="panel form" onSubmit={(event) => { event.preventDefault(); onSave(draft); }}>
      <h2><Shield size={17} />{t("Connection")}</h2>
      <div className="grid">
        <Field label={t("VPN type")}>
          <select value={draft.kind} disabled={fixed} onChange={(e) => {
            setImportError("");
            set({ kind: e.currentTarget.value as VpnKind, host: "", port: 443, username: "", authentication: "password",
              rememberPassword: false, ovpn: undefined });
          }}>
            {vpnKinds.map((kind) => <option key={kind.id} value={kind.id}>{kind.name}</option>)}
          </select>
        </Field>
        <Field label={t("Name")}><input required value={draft.name} disabled={fixed} onChange={(e) => set({ name: e.currentTarget.value })} /></Field>
        <Field label={t("Runs on")}>
          <select value={draft.backend} disabled={fixed} onChange={(e) => set({ backend: e.currentTarget.value as Backend })}>
            <option value="wsl" disabled={!installed.wsl && draft.backend !== "wsl"}>{t("WSL 2")}</option>
            <option value="native" disabled={!installed.native && draft.backend !== "native"}>{t("Native Windows")}</option>
          </select>
        </Field>
        {openvpn ? (
          <div className="ovpn-import">
            <div className="row">
              <button type="button" className="ghost" disabled={fixed} onClick={pickProfile}>
                {picking ? t("Checking…") : t("Choose .ovpn file")}
              </button>
              {draft.ovpn && <b>{draft.host}:{draft.port} · {draft.ovpn.transport.toUpperCase()}
                {(draft.ovpn.remotes?.length ?? 1) > 1 && " · " + t("{n} servers", { n: draft.ovpn.remotes!.length })}</b>}
            </div>
            {draft.ovpn && <span className="quiet">{draft.ovpn.path}</span>}
            <span className="quiet">{t("Keep this file in place. It needs inline certificates and a verified server name or fingerprint.")}</span>
            {draft.ovpn?.encryptedKey && <span className="quiet">{t("Its private key is encrypted: the passphrase is asked on each connection.")}</span>}
            {importError && <p className="alert" role="alert">{importError}</p>}
          </div>
        ) : <>
        <Field label={t("Gateway")}>
          <input required placeholder="vpn.example.com" spellCheck={false} value={draft.host} disabled={fixed}
            onChange={(e) => set({ host: e.currentTarget.value })} />
        </Field>
        <Field label={t("Port")}><input required type="number" min={1} max={65535} value={draft.port || ""} disabled={fixed}
          onChange={(e) => set({ port: e.currentTarget.valueAsNumber || 0 })} /></Field>
        <Field label={t("Sign-in")}>
          <select value={draft.authentication} disabled={fixed} onChange={(e) => set({ authentication: e.currentTarget.value as Authentication })}>
            <option value="password">{t("Password + code")}</option>
            <option value="saml">{t("Browser (SAML)")}</option>
          </select>
        </Field>
        </>}
        {openvpn && !draft.ovpn?.password ? (
          draft.ovpn && <span className="quiet">{t("Client certificate")}</span>
        ) : draft.authentication === "saml" ? (
          <Field label={t("Callback port")}>
            <input type="number" min={1} max={65535} required value={draft.samlPort || ""} disabled={fixed}
              onChange={(e) => set({ samlPort: e.currentTarget.valueAsNumber || 0 })} />
          </Field>
        ) : (
          <Field label={t("Username")}>
            <input autoComplete="username" value={draft.username} disabled={fixed} onChange={(e) => set({ username: e.currentTarget.value })} />
          </Field>
        )}
      </div>
      {openvpn && <p className="quiet">{draft.backend === "native"
        ? t("Install OpenVPN Community 2.7 with DCO and tapctl in Program Files. Windows asks for approval on each connection.")
        : t("Requires OpenVPN 2.6 or later in the default WSL 2 distribution.")}</p>}
      {!openvpn && draft.backend === "native" && (
        <p className="quiet">{installed.native
          ? t("Native Windows: a Wintun adapter, no WSL. Ranges that overlap other routes and learn mode need WSL 2.")
          : t("The Native Windows backend is not installed. Run the installer again and choose it.")}</p>
      )}
      <h2><SlidersHorizontal size={17} />{t("Options")}</h2>
      <label className="check"><input type="checkbox" checked={draft.autoDetect} disabled={fixed}
        onChange={(e) => set({ autoDetect: e.currentTarget.checked })} /> {t("Use gateway routes and DNS")}</label>
      {(!openvpn || draft.backend === "wsl") && <label className="check"><input type="checkbox" checked={draft.keepAlive} disabled={busy}
        onChange={(e) => set({ keepAlive: e.currentTarget.checked })} /> {t("Keep alive (traffic every 5 minutes)")}</label>}
      <label className="check remember"><input type="checkbox" checked={draft.autoReconnect} disabled={busy}
        onChange={(e) => set({ autoReconnect: e.currentTarget.checked })} />
        <span>{t("Reconnect after an unexpected drop")}
          <span className="quiet">{t("If it needs a code, a browser sign-in or Windows approval, it is tried once and then paused.")}</span></span>
      </label>
      {draft.authentication === "password" && (!openvpn || draft.ovpn?.password) && (
        <label className="check remember"><input type="checkbox" checked={draft.rememberPassword} disabled={busy}
          onChange={(e) => set({ rememberPassword: e.currentTarget.checked })} />
          <span>{t("Remember password in Windows Credential Manager")}
            <span className="quiet">{t("Saved after the next successful sign-in on this PC. Codes are always asked.")}</span></span>
        </label>
      )}
      <div className="grid">
        <Field label={t("Always route")}>
          <input placeholder="10.0.10.0/24" spellCheck={false} value={draft.networks} disabled={busy}
            onChange={(e) => set({ networks: e.currentTarget.value })} />
        </Field>
        <Field label={t("Never route")}>
          <input placeholder="10.0.99.0/24" spellCheck={false} value={draft.excluded} disabled={busy}
            onChange={(e) => set({ excluded: e.currentTarget.value })} />
        </Field>
      </div>
      <div className="row end-row">
        {onCancel && <button type="button" className="ghost" onClick={onCancel}>{t("Cancel")}</button>}
        <button className="action small" disabled={busy || picking || (openvpn && !draft.ovpn)}>{t("Save")}</button>
      </div>
    </form>
  );
}

async function start() {
  const [preferences, installer] = await Promise.all([
    invoke<Preferences>("preferences").catch(() => null),
    invoke<string | null>("installer_language").catch(() => null),
  ]);
  setLanguage(resolve(preferences?.language ?? "", installer));
  const root = createRoot(document.getElementById("root")!);
  const page = window.location.hash;
  root.render(page === "#settings" ? <SettingsWindow initial={preferences} /> : page === "#tray" ? <TrayWindow enabled={Boolean(preferences?.recentDestinations)} /> : <App />);
}

void start();
