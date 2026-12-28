import { useEffect, useRef, useState } from "react";
import { Pause, Play, Trash2 } from "lucide-react";
import { modeText, t, tr } from "./i18n";
import { stateNames, toneOf, type Profile, type ProfileId, type Mapping } from "./types";

const categories = ["Connection", "Sign-in", "Routes", "DNS", "Errors"] as const;
type Category = typeof categories[number];
type Entry = { profile: ProfileId; name: string; time: number; category: Category; detail: string };

// Record changes already visible in the controller snapshot. No log files or prompt answers are copied.
export function useEvents(profiles: Profile[], mappings: Mapping[] | undefined) {
  const previous = useRef(new Map<ProfileId, { profile: Profile; routes: string }>());
  const [events, setEvents] = useState<Entry[]>([]);
  useEffect(() => {
    if (!mappings) return;
    const next = new Map<ProfileId, { profile: Profile; routes: string }>();
    const changes: Entry[] = [];
    const time = Date.now();
    const routesByProfile = new Map<ProfileId, Mapping[]>();
    for (const mapping of mappings) {
      const rows = routesByProfile.get(mapping.profile) ?? [];
      rows.push(mapping);
      routesByProfile.set(mapping.profile, rows);
    }
    for (const profile of profiles) {
      const { id, name, managed, dns } = profile;
      const rows = routesByProfile.get(id) ?? [];
      const routes = JSON.stringify(rows);
      next.set(id, { profile, routes });
      const before = previous.current.get(id);
      const old = before?.profile;
      const record = (category: Category, detail: string) => changes.push({ profile: id, name, time, category, detail });
      if (managed.state !== old?.managed.state || managed.mode !== old?.managed.mode || managed.detail !== old?.managed.detail) {
        const status = t(stateNames[managed.state]) + (managed.mode && managed.state === "connected" ? " · " + modeText(managed.mode) : "");
        record(managed.state === "failed" ? "Errors" : "Connection", status + (managed.detail ? " — " + tr(managed.detail) : ""));
      }
      if (managed.prompt && managed.prompt.kind !== old?.managed.prompt?.kind) record("Sign-in", t("Needs input"));
      if (managed.notice && managed.notice !== old?.managed.notice) record("Errors", tr(managed.notice));
      if (routes !== before?.routes && (before || rows.length)) {
        const usable = rows.filter((row) => !row.blocked);
        const translated = usable.filter((row) => row.alias).length;
        const counts = [t("{n} direct", { n: usable.length - translated }), t("{n} translated", { n: translated })];
        if (usable.length !== rows.length) counts.push(t("{n} blocked", { n: rows.length - usable.length }));
        record("Routes", counts.join(" · "));
      }
      if (JSON.stringify(dns) !== JSON.stringify(old?.dns) && (old || dns.servers.length || dns.blocked)) {
        record(dns.blocked ? "Errors" : "DNS", dns.blocked ? tr(dns.blocked) : [...dns.suffixes, ...dns.servers].join(" · ") || t("Off"));
      }
    }
    const removed = Array.from(previous.current.keys()).some((id) => !next.has(id));
    previous.current = next;
    if (changes.length || removed) {
      setEvents((rows) => [...changes, ...rows.filter((row) => next.has(row.profile))].slice(0, 300));
    }
  }, [profiles, mappings]);
  return { events, clear: () => setEvents([]) };
}

export function Events({ profiles, events, clear }: ReturnType<typeof useEvents> & { profiles: Profile[] }) {
  const [vpn, setVpn] = useState("");
  const [category, setCategory] = useState("");
  const [paused, setPaused] = useState<Entry[] | null>(null);
  const rows = (paused ?? events).filter((row) => (!vpn || row.profile === vpn) && (!category || row.category === category));
  return <>
    <header className="page-head">
      <h1>{t("Events")}</h1>
      <button className="ghost" onClick={() => setPaused(paused ? null : events)}>
        {paused ? <Play size={14} /> : <Pause size={14} />}{paused ? t("Resume") : t("Pause")}
      </button>
    </header>
    <section className="panel">
      <div className="row">
        <select value={vpn} onChange={(e) => setVpn(e.target.value)} aria-label={t("Connection")}>
          <option value="">{t("All connections")}</option>
          {profiles.map((profile) => <option key={profile.id} value={profile.id}>{profile.name}</option>)}
        </select>
        <select value={category} onChange={(e) => setCategory(e.target.value)} aria-label={t("Event type")}>
          <option value="">{t("All events")}</option>
          {categories.map((entry) => <option key={entry} value={entry}>{t(entry)}</option>)}
        </select>
        <button className="link" onClick={() => { clear(); setPaused(null); }}><Trash2 size={14} />{t("Clear")}</button>
      </div>
      <ul className="event-list">
        {rows.map((entry, i) => <li key={i}>
          <time>{new Date(entry.time).toLocaleTimeString()}</time>
          <b className={toneOf(entry.profile)}>{entry.name}</b>
          <span className={entry.category === "Errors" ? "warn" : "quiet"}>{t(entry.category)}</span>
          <span>{entry.detail}</span>
        </li>)}
      </ul>
      {!rows.length && <p className="quiet">{t("Nothing yet.")}</p>}
    </section>
  </>;
}
