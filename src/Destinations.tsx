import { invoke } from "@tauri-apps/api/core";
import { Bookmark, BookmarkCheck, Search } from "lucide-react";
import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { inside, parse } from "./cidr";
import { t, tr } from "./i18n";
import type { Inspection, Mapping, Profile, ProfileId, Recent } from "./types";
import { toneOf } from "./types";

type Perform = (name: string, operation: () => Promise<void>) => Promise<void>;

function ago(milliseconds: number, now: number): string {
  const seconds = Math.max(0, Math.round((now - milliseconds) / 1000));
  return seconds < 5 ? t("just now") : seconds < 60 ? t("{n} s ago", { n: seconds }) : t("{n} min ago", { n: Math.floor(seconds / 60) });
}

export function Copy({ value }: { value: string }) {
  const [label, setLabel] = useState("Copy");
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setLabel("Copied");
    } catch { setLabel("Copy failed"); }
    window.setTimeout(() => setLabel("Copy"), 1200);
  }
  return (
    <button type="button" className="link" onClick={copy} aria-live="polite">{t(label)}</button>
  );
}

function Via({ profile, names }: { profile: ProfileId | null; names: Record<string, string> }) {
  if (!profile) return <span className="quiet">{t("Direct")}</span>;
  return <span className="via"><span className={`chip ${toneOf(profile)}`} aria-hidden="true" />{names[profile] ?? profile}</span>;
}

type RouteAction = "via" | "direct" | "undo" | "save";

/** The tray and the main window use the same inspection, session rules and Windows acknowledgements. */
export function useInspection(perform: Perform) {
  const [result, setResult] = useState<Inspection | null>(null);
  const request = useRef(0);

  const inspect = useCallback(async (query: string, previous?: Inspection) => {
    const id = ++request.current;
    const next = await invoke<Inspection>("inspect_destination", { query });
    if (id !== request.current) return;
    // Refresh the route of the exact IP chosen at lookup time. A second DNS
    // lookup might return another host and move the user's action to that IP.
    if (previous && previous.query !== previous.address && previous.address === next.address) {
      setResult({ ...next, query: previous.query, name: previous.name, dns: previous.dns });
    } else setResult(next);
  }, []);

  useEffect(() => {
    if (!result) return;
    const refresh = () => void inspect(result.address, result).catch(() => undefined);
    const changed = listen("route-changed", refresh);
    const timer = window.setInterval(refresh, result.pending ? 800 : 5000);
    return () => { window.clearInterval(timer); void changed.then((stop) => stop()); };
  }, [result, inspect]);

  function clear() {
    request.current++;
    setResult(null);
  }

  const change = (profile: ProfileId, action: RouteAction) => void perform("route-via", async () => {
    if (!result || result.pending) return;
    const id = request.current;
    await invoke("route_via", { profile, address: result.address, action });
    if (id === request.current) await inspect(result.address, result);
  });
  return { result, inspect, clear, change };
}

type BookmarkEntry = { query: string; label: string; tags: string };
function readBookmarks(): BookmarkEntry[] {
  try {
    const entries = JSON.parse(localStorage.getItem("bookmarks") ?? "[]");
    return entries.filter((row: BookmarkEntry) => row && typeof row.query === "string"
      && typeof row.label === "string" && typeof row.tags === "string");
  } catch { return []; }
}

function useBookmarkPaths(saved: BookmarkEntry[], profiles: Profile[]) {
  const sessions = profiles.filter((p) => p.managed.state === "connected")
    .map((p) => p.id + ":" + p.managed.mode).join(",");
  const [paths, setPaths] = useState(new Map<string, ProfileId | null | "unknown">());

  useEffect(() => {
    setPaths(new Map());
    if (!sessions || !saved.length) return;
    let stopped = false;
    let request = 0;
    const addresses = new Map<string, string | null>();
    const hosts: string[] = [];
    for (const { query } of saved) {
      if (parse(query + "/32")) addresses.set(query, query);
      else hosts.push(query);
    }

    async function refresh() {
      const id = ++request;
      const ips = [...new Set([...addresses.values()].filter((ip) => ip !== null))];
      const routes: Record<string, ProfileId | null> = ips.length
        ? await invoke<Record<string, ProfileId | null>>("bookmark_paths", { addresses: ips }).catch(() => ({}))
        : {};
      if (stopped || id !== request) return;
      const next = new Map<string, ProfileId | null | "unknown">();
      for (const [query, ip] of addresses) {
        next.set(query, ip && routes[ip] !== undefined ? routes[ip] : "unknown");
      }
      setPaths(next);
    }

    // Keep slow DNS lookups independent of IP bookmarks and the route refresh.
    let dnsTimer: number;
    let updateTimer: number;
    async function resolveHosts() {
      const queue = hosts.values();
      async function worker() {
        for (const query of queue) {
          const ip = await invoke<string>("bookmark_address", { query }).catch(() => null);
          if (stopped) return;
          addresses.set(query, ip);
          window.clearTimeout(updateTimer);
          updateTimer = window.setTimeout(refresh, 100);
        }
      }
      await Promise.all([worker(), worker(), worker(), worker()]);
      if (!stopped) dnsTimer = window.setTimeout(resolveHosts, 60000);
    }
    if (hosts.length) void resolveHosts();
    void refresh();
    const timer = window.setInterval(refresh, 5000);
    const changed = listen("route-changed", refresh);
    return () => {
      stopped = true;
      window.clearTimeout(dnsTimer);
      window.clearTimeout(updateTimer);
      window.clearInterval(timer);
      void changed.then((stop) => stop());
    };
  }, [saved, sessions]);
  return (query: string) => sessions ? paths.get(query) : null;
}

/** "Where does this destination go?", recent destinations and the network tree. */
export function DestinationsPage({ profiles, mappings, enabled, busy, perform, showMap }: {
  profiles: Profile[]; mappings: Mapping[]; enabled: boolean; busy: boolean; perform: Perform;
  showMap: (cidr: string) => void;
}) {
  const names = Object.fromEntries(profiles.map((profile) => [profile.id, profile.name]));
  const [query, setQuery] = useState("");
  const [saved, setSaved] = useState(readBookmarks);
  const bookmarkPath = useBookmarkPaths(saved, profiles);
  const [editing, setEditing] = useState<BookmarkEntry | null>(null);
  const [filter, setFilter] = useState("");
  const { result, inspect, clear, change } = useInspection(perform);
  const [lookup, setLookup] = useState("");
  const bookmark = saved.find((row) => row.query === lookup);
  const updateBookmarks = (entries: BookmarkEntry[]) => void perform("bookmarks", async () => {
    localStorage.setItem("bookmarks", JSON.stringify(entries));
    setSaved(entries);
    setEditing(null);
  });
  const [recent, setRecent] = useState<Recent[]>([]);
  const [vpnOnly, setVpnOnly] = useState(false);
  const [recentFilter, setRecentFilter] = useState("");
  const [now, setNow] = useState(Date.now());
  const connected = profiles.some((profile) => profile.managed.state === "connected");

  useEffect(() => {
    if (!enabled || !connected) return setRecent([]);
    let cancelled = false;
    const load = () => {
      setNow(Date.now());
      void invoke<Recent[]>("recent_destinations").then((rows) => { if (!cancelled) setRecent(rows); }).catch(() => undefined);
    };
    load();
    const timer = window.setInterval(load, 2000);
    return () => { cancelled = true; window.clearInterval(timer); };
  }, [enabled, connected]);

  function pick(value: string) {
    setQuery(value);
    setLookup(value);
    setEditing(null);
    clear();
    window.scrollTo(0, 0);
    void perform("inspect", () => inspect(value));
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    if (query.trim()) pick(query.trim());
  }

  const needle = recentFilter.trim().toLowerCase();
  const shown = recent.filter((row) => (!vpnOnly || row.via) &&
    [row.name, row.address, row.original, row.application, row.via ? names[row.via] : t("Direct")]
      .some((value) => value?.toLowerCase().includes(needle)));
  return (
    <div className="stack">
      <section className="panel">
        <h2>{t("Where does this destination go?")}</h2>
        <form className="row lookup" onSubmit={submit}>
          <Search size={16} /><input value={query} placeholder="10.42.0.18 · intranet.corp.example" spellCheck={false} aria-label={t("Destination")}
            onChange={(event) => setQuery(event.currentTarget.value)} />
          <button className="action small" disabled={busy || !query.trim()}>{t("Inspect")}</button>
        </form>
        {result && <>
          <InspectionView result={result} names={names} busy={busy} change={change} showMap={showMap} />
          <div className="row">
            <button className="link" onClick={() => setEditing(bookmark ?? { query: lookup, label: "", tags: "" })}>
              {bookmark ? <BookmarkCheck size={15} /> : <Bookmark size={15} />}
              {bookmark ? t("Edit bookmark") : t("Add bookmark")}
            </button>
            <button className="link" onClick={() => { clear(); setEditing(null); setQuery(""); }}>{t("Close")}</button>
          </div>
          {editing && <form className="row bookmark-edit" onSubmit={(event) => {
            event.preventDefault();
            updateBookmarks([editing, ...saved.filter((row) => row.query !== editing.query)]);
          }}>
            <code>{editing.query}</code>
            <input aria-label={t("Name")} placeholder={t("Name")} maxLength={70} value={editing.label}
              onChange={(e) => setEditing({ ...editing, label: e.target.value })} />
            <input aria-label={t("Tags")} placeholder={t("Tags")} maxLength={100} value={editing.tags}
              onChange={(e) => setEditing({ ...editing, tags: e.target.value })} />
            <button className="action small">{t("Save")}</button>
            {bookmark && <button className="ghost danger" type="button" onClick={() =>
              updateBookmarks(saved.filter((row) => row.query !== editing.query))}>{t("Remove")}</button>}
            <button className="ghost" type="button" onClick={() => setEditing(null)}>{t("Cancel")}</button>
          </form>}
        </>}
      </section>
      {saved.length > 0 && <section className="panel">
        <div className="traffic-head"><h2>{t("Bookmarks")}</h2>
          <input aria-label={t("Search bookmarks")} placeholder={t("Search bookmarks")} value={filter}
            onChange={(e) => setFilter(e.target.value)} />
        </div>
        <ul className="list">
          {saved.filter((entry) => [entry.label, entry.tags, entry.query].some((value) =>
            value.toLowerCase().includes(filter.trim().toLowerCase()))).map((entry) => (
            <li key={entry.query}>
              <button className="link" onClick={() => pick(entry.query)}><Bookmark size={14} />{entry.label || entry.query}</button>
              <BookmarkPath via={bookmarkPath(entry.query)} names={names} />
              {entry.label && <code>{entry.query}</code>}
              <span className="quiet">{entry.tags}</span>
              <button className="link" disabled={busy} onClick={() => updateBookmarks(saved.filter((row) => row !== entry))}>{t("Remove")}</button>
            </li>
          ))}
        </ul>
      </section>}

      <section className="panel">
        <div className="traffic-head">
          <h2>{t("Recent destinations")}</h2>
          {enabled && connected && <input type="search" aria-label={t("Search destinations")} placeholder={t("Search destinations")}
            value={recentFilter} onChange={(event) => setRecentFilter(event.target.value)} />}
          <span className="row">
            <label className="check"><input type="checkbox" checked={vpnOnly} onChange={(event) => setVpnOnly(event.currentTarget.checked)} />
              {t("Only through VPNs")}</label>
            <button className="ghost tiny" disabled={!recent.length} onClick={() => void invoke("hide_destination", { address: null })
              .then(() => setRecent([]))}>{t("Clear")}</button>
          </span>
        </div>
        {!enabled ? <p className="quiet">{t("Recent destinations are off in Settings.")}</p>
          : !connected ? <p className="quiet">{t("Shown while a VPN is connected. Kept in memory for five minutes.")}</p>
          : shown.length ? (
            <div className="table-scroll"><table>
              <thead><tr><th>{t("Destination")}</th><th>{t("Application")}</th><th>{t("Path")}</th><th>{t("Seen")}</th><th /></tr></thead>
              <tbody>{shown.map((row) => (
                <tr key={row.address}>
                  <td>{row.name && <div>{row.name}</div>}<code>{row.address}:{row.port}</code>
                    {row.original && <div className="quiet">{t("stands for {original}", { original: row.original })}</div>}</td>
                  <td>{row.application}</td>
                  <td><Via profile={row.via} names={names} /></td>
                  <td className="quiet">{ago(row.lastSeen, now)}</td>
                  <td><span className="row end">
                    <button className="link" onClick={() => pick(row.address)}>{t("Inspect")}</button>
                    <button className="link" onClick={() => void invoke("hide_destination", { address: row.address })
                      .then(() => setRecent((rows) => rows.filter((item) => item.address !== row.address)))}>{t("Hide")}</button>
                  </span></td>
                </tr>
              ))}</tbody>
            </table></div>
          ) : <p className="quiet">{t(recent.length ? "No matches" : "Nothing yet.")}</p>}
      </section>

      <NetworkTree profiles={profiles} mappings={mappings} recent={recent} names={names}
        onPick={pick} />
    </div>
  );
}

function BookmarkPath({ via, names }: { via: ProfileId | null | "unknown" | undefined; names: Record<string, string> }) {
  return <span className="bookmark-path">
    {via === undefined || via === "unknown"
      ? <span className="quiet">{t(via === undefined ? "Checking…" : "Unknown")}</span>
      : <Via profile={via} names={names} />}
  </span>;
}

export function InspectionView({ result, names, busy, change, showMap }: {
  result: Inspection; names: Record<string, string>; busy: boolean;
  change: (profile: ProfileId, action: RouteAction) => void; showMap?: (cidr: string) => void;
}) {
  const rules = result.sessionRules;
  const alias = Boolean(result.original);
  return (
    <div className="inspection">
      {showMap && <dl className="facts">
        <dt>{t("Address")}</dt><dd><code>{result.address}</code> <Copy value={result.address} />{result.name && <span className="quiet"> · {result.name}</span>}</dd>
        <dt>{t("Goes through")}</dt><dd><Via profile={result.via} names={names} />
          {result.pending && <span className="quiet"> · {t("Applying…")}</span>}</dd>
        {result.original && <><dt>{t("On that network")}</dt><dd><code>{result.original}</code> <Copy value={result.original} />
          <span className="quiet"> · {t("this address is an alias")}</span></dd></>}
        {result.rule && <><dt>{t("Rule")}</dt><dd>
          <code>{result.rule.original}</code>{result.rule.alias && <> → <code className="alias">{result.rule.alias}</code></>}{" "}
          <span className={"tag " + result.rule.origin}>{t(result.rule.origin === "manual" ? "yours" : result.rule.origin === "detected"
            ? "gateway" : result.rule.origin === "session" ? "this session" : "learned")}</span>{" "}
          <button type="button" className="link" onClick={() => showMap(result.rule!.original)}>{t("Show mapping")}</button>
          {result.rule.blocked && <div className="warn">{tr(result.rule.blocked)}</div>}
        </dd></>}
        <dt>{t("Windows route")}</dt><dd>{result.windowsRoute
          ? <><code>{result.windowsRoute[0]}</code> {t("via {name}", { name: result.windowsRoute[1] })}</> : t("None")}</dd>
        {result.dns && <><dt>{t("Name answered by")}</dt><dd>{t("{name} split DNS", { name: names[result.dns] ?? result.dns })}</dd></>}
      </dl>}
      {!showMap && <div className="row"><code>{result.address}</code><Via profile={result.via} names={names} />
        {result.pending && t("Applying…")}</div>}

      {(result.equivalents.length > 1 || result.equivalents.some((row) => row.address !== result.address)) && (
        <div className="equivalents">
          <h3>{t("The same host on other VPNs")}</h3>
          <ul className="list">{result.equivalents.map((row) => (
            <li key={row.profile}>
              <Via profile={row.profile} names={names} />
              <code className={row.address !== row.original ? "alias" : undefined}>{row.address}</code><Copy value={row.address} />
              {!row.connected && <span className="quiet">{t("not connected")}</span>}
            </li>
          ))}</ul>
          <p className="quiet">{t("Connections already open stay on the address they used.")}</p>
        </div>
      )}

      {rules.length > 0 && (
        <div className="note">
          {rules.map(([profile, kind]) => (
            <div key={profile + kind}>{kind === "via" ? t("This session: through {name}.", { name: names[profile] ?? profile })
              : t("This session: kept off {name}.", { name: names[profile] ?? profile })}</div>
          ))}
          <div className="row">
            <button type="button" className="ghost danger" disabled={busy || result.pending} onClick={() => change(rules[0][0], "undo")}>{t("Delete mapping")}</button>
            <button type="button" className="ghost" disabled={busy || result.pending} onClick={() => change(rules[0][0], "save")}>{t("Save permanently")}</button>
          </div>
        </div>
      )}

      {!alias && result.candidates.length > 0 && (
        <div className="route-via">
          {showMap && <h3>{t("Route via")}</h3>}
          {result.public && <p className="quiet">{t("A public address can serve several sites: the rule applies to all of them.")}</p>}
          <div className="row">
            {result.candidates.map((candidate) => (
              <button type="button" key={candidate.profile} className="ghost" disabled={busy || result.pending || result.via === candidate.profile}
                title={candidate.eligible ? undefined : t("This VPN may not route this address.")}
                onClick={() => change(candidate.profile, "via")}>
                <span className={`chip ${toneOf(candidate.profile)}`} aria-hidden="true" /> {names[candidate.profile] ?? candidate.profile}
                {!candidate.eligible && " ⚠"}
              </button>
            ))}
            {result.via && !rules.some(([, kind]) => kind === "direct") && (
              <button type="button" className="ghost" disabled={busy || result.pending} onClick={() => change(result.via!, "direct")}>{t("Keep direct")}</button>
            )}
          </div>
          <p className="quiet">{t("Applies to new connections this session. Delete the mapping at any time or save it permanently.")}</p>
        </div>
      )}
    </div>
  );
}

/** Windows → VPN → range → hosts seen recently. */
function NetworkTree({ profiles, mappings, recent, names, onPick }: {
  profiles: Profile[]; mappings: Mapping[]; recent: Recent[]; names: Record<string, string>; onPick: (address: string) => void;
}) {
  const [filter, setFilter] = useState("");
  const needle = filter.trim().toLowerCase();
  const matches = (...values: (string | null | undefined)[]) => !needle || values.some((value) => value?.toLowerCase().includes(needle));
  return (
    <section className="panel">
      <div className="traffic-head">
        <h2>{t("Network tree")}</h2>
        <input className="tree-filter" value={filter} placeholder={t("Search")} spellCheck={false} aria-label={t("Search")}
          onChange={(event) => setFilter(event.currentTarget.value)} />
      </div>
      <ul className="tree">
        <li><b>Windows</b>
          <ul>{profiles.map((profile) => {
            const ranges = mappings.filter((row) => row.profile === profile.id);
            const rows = ranges.map((range) => ({
              range,
              hosts: recent.filter((host) => host.via === profile.id && inside(host.address, range.alias ?? range.original)),
            })).filter(({ range, hosts }) => matches(profile.name, range.original, range.alias)
              || hosts.some((host) => matches(host.address, host.name, host.original, host.application)));
            if (needle && !rows.length && !matches(profile.name)) return null;
            return (
              <li key={profile.id}>
                <details open={Boolean(needle) || profile.managed.state === "connected"}>
                  <summary><Via profile={profile.id} names={names} />
                    <span className="quiet"> · {profile.managed.state === "connected" ? t("Online") : t("Offline")}</span></summary>
                  <ul>{rows.map(({ range, hosts }) => (
                    <li key={range.original}>
                      <code>{range.original}</code>{range.alias && <> → <code className="alias">{range.alias}</code></>}
                      {hosts.length > 0 && <ul>{hosts.map((host) => (
                        <li key={host.address}>
                          <button className="link" onClick={() => onPick(host.address)}>{host.name ?? host.address}</button>
                          <span className="quiet"> {host.name && host.address} {host.original && `(${host.original})`} · {host.application}</span>
                        </li>
                      ))}</ul>}
                    </li>
                  ))}{!rows.length && <li className="quiet">{t("No ranges yet.")}</li>}</ul>
                </details>
              </li>
            );
          })}</ul>
        </li>
      </ul>
    </section>
  );
}
