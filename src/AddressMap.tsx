import { useMemo, useState } from "react";
import { addresses, address, block, contains, format, gap, overlaps, parse, supernet, type Range } from "./cidr";
import { t } from "./i18n";
import { slotOf, toneOf, type Mapping, type Origin, type Profile, type ProfileId, type RouteRow } from "./types";

type Kind = "system" | "direct" | "translated" | "alias" | "excluded";
type Item = {
  key: string; range: Range; cidr: string; lane: string; tone: string; kind: Kind;
  label: string; detail: string; conflict: boolean; profile?: ProfileId; origin?: Origin; blocked?: boolean;
  sessionCidr?: string;
};
export type RangeAction = "pin" | "exclude" | "unpin" | "unexclude" | "deleteSession";

const kindNames: Record<Kind, string> = {
  system: "route", direct: "direct", translated: "translated away", alias: "alias", excluded: "never",
};
const originNames: Record<Origin, string> = { manual: "yours", detected: "gateway", learned: "learned", session: "this session" };

/** The address blocks (10/8, 172.16/12, 192.168/16, 100.64/10, or a public /8) that hold VPN ranges. */
export function blocksOf(mappings: Mapping[], profiles: Profile[]): { cidr: string; count: number }[] {
  const found = new Map<string, { range: Range; count: number }>();
  const add = (cidr: string) => {
    const range = parse(cidr);
    if (!range) return;
    const root = block(range);
    const entry = found.get(format(root)) ?? { range: root, count: 0 };
    entry.count += 1;
    found.set(format(root), entry);
  };
  mappings.forEach((row) => {
    add(row.original);
    if (row.alias) add(row.alias);
  });
  profiles.forEach((profile) => {
    profile.connection?.excluded.forEach(add);
    profile.sessionExcluded.forEach(add);
  });
  return [...found.entries()].sort((a, b) => a[1].range.start - b[1].range.start).map(([cidr, entry]) => ({ cidr, count: entry.count }));
}

/**
 * One ruler per address block that holds a VPN range. Lanes stack what claims each stretch of
 * addresses: Windows and other VPNs, each VPNMosaic connection, and the alias ranges translated
 * traffic uses. Click a segment to zoom to its /16, then its /24. Every VPN range can be kept,
 * excluded or removed here, and new ones added.
 */
export function AddressMap({ mappings, routes, names, profiles, focus, only, initialRange, busy, onEdit, onReassign }: {
  mappings: Mapping[]; routes: RouteRow[]; names: Record<string, string>; profiles: Profile[];
  focus?: ProfileId; only?: string; initialRange?: string; busy: boolean;
  onEdit: (profile: ProfileId, action: RangeAction, cidr: string) => void;
  onReassign: (profile: ProfileId, original: string) => void;
}) {
  const [zoom, setZoom] = useState<Record<string, Range[]>>(() => {
    const target = initialRange && parse(initialRange);
    const paths: Record<string, Range[]> = {};
    if (target && only && format(block(target)) === only && target.prefix > block(target).prefix) {
      paths[only] = [target];
    }
    return paths;
  });
  const items = useMemo(() => {
    const result: Item[] = [];
    for (const row of mappings) {
      if (focus && row.profile !== focus) continue;
      const original = parse(row.original);
      if (!original) continue;
      const name = names[row.profile] ?? row.profile;
      const sessionCidr = row.origin === "session" ? row.original : undefined;
      result.push({
        key: `${row.profile}-o-${row.original}`, range: original, cidr: row.original, lane: row.profile, tone: toneOf(row.profile),
        kind: row.alias ? "translated" : "direct", label: `${name} ${row.original}`, conflict: row.conflicts.length > 0 || Boolean(row.blocked),
        profile: row.profile, origin: row.origin, blocked: Boolean(row.blocked), sessionCidr,
        detail: row.alias ? t("reached at {alias}", { alias: row.alias }) + (row.conflicts.length ? t(" · clashes with {list}", { list: row.conflicts.join(", ") }) : "")
          : t("{origin} range, routed directly", { origin: t(originNames[row.origin]) }),
      });
      const alias = row.alias ? parse(row.alias) : null;
      if (alias && row.alias) {
        result.push({
          key: `${row.profile}-a-${row.alias}`, range: alias, cidr: row.alias, lane: "aliases", tone: toneOf(row.profile), kind: "alias", profile: row.profile,
          label: t("{label} alias {alias}", { label: name, alias: row.alias }), detail: t("stands for {original}", { original: row.original }), conflict: Boolean(row.blocked), sessionCidr,
        });
      }
    }
    for (const profile of profiles) {
      if (focus && profile.id !== focus) continue;
      const exclusions = (profile.connection?.excluded ?? []).map((cidr) => ({ cidr, temporary: false }));
      for (const cidr of profile.sessionExcluded) exclusions.push({ cidr, temporary: true });
      for (const { cidr, temporary } of exclusions) {
        const range = parse(cidr);
        if (!range) continue;
        result.push({
          key: `${profile.id}-x-${temporary}-${cidr}`, range, cidr, lane: profile.id, tone: toneOf(profile.id), kind: "excluded", profile: profile.id,
          label: `${profile.name} ${cidr}`, detail: temporary ? t("direct this session") : t("never via this VPN"), conflict: false,
          sessionCidr: temporary ? cidr : undefined,
        });
      }
    }
    for (const route of routes) {
      if (route.owner) continue;
      const range = parse(route.cidr);
      if (!range) continue;
      result.push({
        key: `s-${route.source}-${route.cidr}`, range, cidr: route.cidr, lane: "system", tone: "tone-system", kind: "system",
        label: `${route.source} ${route.cidr}`, detail: route.source, conflict: false,
      });
    }
    return result;
  }, [mappings, routes, names, profiles, focus]);

  const blocks = useMemo(() => {
    const found = new Map<string, Range>();
    for (const item of items) {
      if (item.kind === "system") continue;
      const root = block(item.range);
      found.set(format(root), root);
    }
    return [...found.values()].filter((root) => !only || format(root) === only).sort((a, b) => a.start - b.start);
  }, [items, only]);

  const editable = profiles.filter((profile) => profile.connection && (!focus || profile.id === focus));
  if (!blocks.length) {
    return (
      <div className="map">
        <p className="quiet">{t("No ranges yet.")}</p>
        {editable.length > 0 && <AddRange profiles={editable} busy={busy} onEdit={onEdit} />}
      </div>
    );
  }

  return (
    <div className="map">
      {blocks.map((root) => {
        const key = format(root);
        const path = zoom[key] ?? [];
        const domain = path.at(-1) ?? root;
        const visible = items.filter((item) => overlaps(item.range, domain));
        const lanes = [
          ...(focus ? [focus] : [...new Set(visible.filter((item) => item.kind !== "system" && item.kind !== "alias").map((item) => item.lane))]
            .sort((a, b) => slotOf(a as ProfileId) - slotOf(b as ProfileId))),
          "aliases", "system",
        ].filter((lane, index, all) => all.indexOf(lane) === index && visible.some((item) => item.lane === lane));
        const laneName = (lane: string) => lane === "system" ? t("Windows & other VPNs") : lane === "aliases" ? t("Translated to") : names[lane] ?? lane;
        const x = (value: number) => Math.min(1000, Math.max(0, (value - domain.start) / domain.size * 1000));
        const zoomTo = (item: Item) => {
          const next = [16, 24].find((bits) => bits > domain.prefix && bits <= item.range.prefix);
          const target = next ? supernet(item.range, next) : item.range;
          if (target.prefix <= domain.prefix || !contains(domain, target)) return;
          setZoom({ ...zoom, [key]: [...path, target] });
        };
        const focusItems = visible.filter((item) => item.kind !== "system").sort((a, b) => a.range.start - b.range.start);
        return (
          <section className="ruler" key={key}>
            <header>
              <nav className="crumbs" aria-label={t("Zoom")}>
                {[root, ...path].map((range, index) => (
                  <button key={format(range)} className={index === path.length ? "current" : ""} disabled={index === path.length}
                    onClick={() => setZoom({ ...zoom, [key]: path.slice(0, index) })}>{format(range)}</button>
                ))}
              </nav>
              <span className="quiet">{addresses(domain.size)}</span>
            </header>
            <div className="lanes">
              {lanes.map((lane) => (
                <div className="lane" key={lane}>
                  <span className={"lane-name " + (lane === "aliases" ? "tone-alias" : lane === "system" ? "tone-system" : toneOf(lane as ProfileId))}>{laneName(lane)}</span>
                  <svg viewBox="0 0 1000 20" preserveAspectRatio="none" role="img" aria-label={laneName(lane)}>
                    <line x1="0" x2="1000" y1="10" y2="10" className="track" />
                    {visible.filter((item) => item.lane === lane).map((item) => {
                      const left = x(item.range.start);
                      const width = Math.max(4, x(item.range.start + item.range.size) - left);
                      return (
                        <rect key={item.key} x={Math.min(left, 996)} y="3" width={width} height="14"
                          className={`seg ${item.tone} kind-${item.kind}${item.conflict ? " clash" : ""}`}
                          onClick={() => zoomTo(item)}>
                          <title>{`${item.label} · ${t(kindNames[item.kind])}\n${item.detail}`}</title>
                        </rect>
                      );
                    })}
                  </svg>
                </div>
              ))}
            </div>
            <div className="axis" aria-hidden="true">
              <span>{address(domain.start)}</span>
              <span>{address(domain.start + domain.size / 2)}</span>
              <span>{address(domain.start + domain.size - 1)}</span>
            </div>
            <ul className="neighbors">
              {focusItems.map((item) => {
                const others = visible.filter((other) => other.lane !== item.lane && other.key !== item.key
                  && !(item.kind === "translated" && other.kind === "alias" && other.profile === item.profile)
                  && !(item.kind === "alias" && other.profile === item.profile));
                const clashes = others.filter((other) => overlaps(other.range, item.range));
                const nearest = others.filter((other) => !overlaps(other.range, item.range))
                  .map((other) => ({ other, distance: gap(item.range, other.range) }))
                  .sort((a, b) => a.distance - b.distance)[0];
                return (
                  <li key={item.key}>
                    <i className={`chip ${item.tone} kind-${item.kind}`} />
                    <code>{item.cidr}</code>
                    <span className="quiet">{laneName(item.lane)} · {item.detail}</span>
                    {clashes.length > 0 && <span className="clash-note">{t("overlaps {list}", { list: clashes.map((other) => other.label).join(", ") })}</span>}
                    {!clashes.length && nearest && nearest.distance < 65536 && (
                      <span className="near-note">{t("{distance} from {label}", { distance: addresses(nearest.distance), label: nearest.other.label })}</span>
                    )}
                    <ItemActions item={item} busy={busy} onEdit={onEdit} onReassign={onReassign} />
                  </li>
                );
              })}
            </ul>
            {editable.length > 0 && <AddRange profiles={editable} busy={busy} onEdit={onEdit} />}
          </section>
        );
      })}
      <p className="legend quiet">
        <i className="chip tone-system kind-system" /> {t("other")}
        <i className="chip tone-0 kind-direct" /> {t("direct")}
        <i className="chip tone-0 kind-translated" /> {t("translated")}
        <i className="chip tone-0 kind-alias" /> {t("alias")}
        <i className="chip tone-0 kind-excluded" /> {t("never")}
        <i className="chip clash-chip" /> {t("overlap")}
      </p>
    </div>
  );
}

/** Keep, exclude, remove or re-alias one range, by where it came from. */
function ItemActions({ item, busy, onEdit, onReassign }: {
  item: Item; busy: boolean; onEdit: (profile: ProfileId, action: RangeAction, cidr: string) => void;
  onReassign: (profile: ProfileId, original: string) => void;
}) {
  const { profile, sessionCidr } = item;
  if (!profile) return null;
  if (sessionCidr) return (
    <span className="row end">
      {(item.kind === "alias" || item.kind === "translated") && <span className="tag session">{t("this session")}</span>}
      <button className="link danger" disabled={busy} onClick={() => onEdit(profile, "deleteSession", sessionCidr)}>
        {t("Delete mapping")}
      </button>
    </span>
  );
  if (item.kind === "alias") return null;
  const button = (label: string, action: () => void) => (
    <button key={label} className="link" disabled={busy} onClick={action}>{t(label)}</button>
  );
  const actions = item.kind === "excluded" ? [button("Remove", () => onEdit(profile, "unexclude", item.cidr))]
    : item.origin === "manual" ? [button("Remove", () => onEdit(profile, "unpin", item.cidr)), button("Exclude", () => onEdit(profile, "exclude", item.cidr))]
      : item.origin === "learned" ? [button("Keep", () => onEdit(profile, "pin", item.cidr)), button("Exclude", () => onEdit(profile, "exclude", item.cidr))]
        : [button("Exclude", () => onEdit(profile, "exclude", item.cidr))];
  if (item.blocked && item.kind === "translated") actions.push(button("Pick a new alias", () => onReassign(profile, item.cidr)));
  return <span className="row end">{actions}</span>;
}

function AddRange({ profiles, busy, onEdit }: {
  profiles: Profile[]; busy: boolean; onEdit: (profile: ProfileId, action: RangeAction, cidr: string) => void;
}) {
  const [profile, setProfile] = useState<ProfileId>(profiles[0].id);
  const [cidr, setCidr] = useState("");
  const valid = parse(cidr) !== null && profiles.some((entry) => entry.id === profile);
  const submit = (action: RangeAction) => {
    onEdit(profile, action, cidr.trim());
    setCidr("");
  };
  return (
    <form className="row add-range" onSubmit={(event) => { event.preventDefault(); if (valid) submit("pin"); }}>
      {profiles.length > 1 && (
        <select aria-label={t("Connection")} value={profile} onChange={(event) => setProfile(event.currentTarget.value as ProfileId)}>
          {profiles.map((entry) => <option key={entry.id} value={entry.id}>{entry.name}</option>)}
        </select>
      )}
      <input aria-label={t("Range")} placeholder="10.20.0.0/16" spellCheck={false} value={cidr}
        onChange={(event) => setCidr(event.currentTarget.value)} />
      <button type="button" className="ghost" disabled={!valid || busy} onClick={() => submit("pin")}>{t("Always route")}</button>
      <button type="button" className="ghost" disabled={!valid || busy} onClick={() => submit("exclude")}>{t("Never route")}</button>
    </form>
  );
}
