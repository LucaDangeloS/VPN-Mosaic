//! The address map: one ruler per address block that holds a VPN range. Lanes stack what claims
//! each stretch of addresses: Windows and other VPNs, each connection, and the alias ranges
//! translated traffic uses. Picking a segment zooms to its /16, then its /24. Every VPN range can
//! be kept, excluded or removed here, and new ones added.

use super::{
    super::*,
    cidr::{address, addresses, parse, Range},
    i18n::{t, tf, tr},
    state::Store,
    widgets::*,
};
use zgui::{prelude::*, reactive::UnsyncCallback, vocab::Role};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    System,
    Direct,
    Translated,
    Alias,
    Excluded,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::System => "route",
            Self::Direct => "direct",
            Self::Translated => "translated away",
            Self::Alias => "alias",
            Self::Excluded => "never",
        }
    }

    fn class(self) -> &'static str {
        match self {
            Self::System => "kind-system",
            Self::Direct => "kind-direct",
            Self::Translated => "kind-translated",
            Self::Alias => "kind-alias",
            Self::Excluded => "kind-excluded",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Lane {
    Vpn(Profile),
    Aliases,
    System,
}

#[derive(Clone, Debug, PartialEq)]
struct Item {
    range: Range,
    cidr: String,
    lane: Lane,
    kind: Kind,
    label: String,
    detail: String,
    conflict: bool,
    profile: Option<Profile>,
    origin: Option<Origin>,
    blocked: bool,
    /// The rule behind it, when it only lasts this session.
    session_cidr: Option<String>,
}

/// The address blocks (10/8, 172.16/12, 192.168/16, 100.64/10, or a public /8) that hold VPN
/// ranges, with how many each has.
pub fn blocks_of(mappings: &[MappingView], profiles: &[ProfileView]) -> Vec<(String, usize)> {
    let ranges = mappings.iter().flat_map(|row| std::iter::once(&row.mapping.original).chain(&row.mapping.alias))
        .chain(profiles.iter().flat_map(|profile| profile.connection.iter().flat_map(|form| &form.excluded).chain(&profile.session_excluded)));
    let mut found: Vec<(Range, usize)> = Vec::new();
    for block in ranges.filter_map(|cidr| parse(cidr)).map(Range::block) {
        match found.iter_mut().find(|(known, _)| *known == block) {
            Some((_, count)) => *count += 1,
            None => found.push((block, 1)),
        }
    }
    found.sort_by_key(|(block, _)| block.start);
    found.into_iter().map(|(block, count)| (block.to_string(), count)).collect()
}

fn items_of(snapshot: &Snapshot, focus: Option<Profile>) -> Vec<Item> {
    let mut items = Vec::new();
    let wanted = |profile: Profile| focus.is_none_or(|focus| focus == profile);
    let name_of = |id: Profile| snapshot.profiles.iter().find(|profile| profile.id == id).map_or_else(|| id.to_string(), |profile| profile.name.clone());
    for MappingView { mapping: row, origin } in snapshot.mappings.iter().filter(|row| wanted(row.mapping.profile)) {
        let Some(range) = parse(&row.original) else { continue };
        let name = name_of(row.profile);
        let session_cidr = (*origin == Origin::Session).then(|| row.original.clone());
        items.push(Item {
            range, cidr: row.original.clone(), lane: Lane::Vpn(row.profile),
            kind: if row.alias.is_some() { Kind::Translated } else { Kind::Direct },
            label: format!("{name} {}", row.original),
            detail: match &row.alias {
                Some(alias) if row.conflicts.is_empty() => tf("reached at {alias}", &[("alias", alias)]),
                Some(alias) => tf("reached at {alias}", &[("alias", alias)]) + &tf(" · clashes with {list}", &[("list", &row.conflicts.join(", "))]),
                None => tf("{origin} range, routed directly", &[("origin", &t(origin_name(*origin)))]),
            },
            conflict: !row.conflicts.is_empty() || row.blocked.is_some(),
            profile: Some(row.profile), origin: Some(*origin), blocked: row.blocked.is_some(), session_cidr: session_cidr.clone(),
        });
        if let Some((alias, range)) = row.alias.as_ref().and_then(|alias| Some((alias, parse(alias)?))) {
            items.push(Item {
                range, cidr: alias.clone(), lane: Lane::Aliases, kind: Kind::Alias,
                label: tf("{label} alias {alias}", &[("label", &name), ("alias", alias)]),
                detail: tf("stands for {original}", &[("original", &row.original)]),
                conflict: row.blocked.is_some(), profile: Some(row.profile), origin: None, blocked: false, session_cidr,
            });
        }
    }
    for profile in snapshot.profiles.iter().filter(|profile| wanted(profile.id)) {
        let saved = profile.connection.iter().flat_map(|form| &form.excluded).map(|cidr| (cidr, false));
        for (cidr, temporary) in saved.chain(profile.session_excluded.iter().map(|cidr| (cidr, true))) {
            let Some(range) = parse(cidr) else { continue };
            items.push(Item {
                range, cidr: cidr.clone(), lane: Lane::Vpn(profile.id), kind: Kind::Excluded, label: format!("{} {cidr}", profile.name),
                detail: t(if temporary { "direct this session" } else { "never via this VPN" }),
                conflict: false, profile: Some(profile.id), origin: None, blocked: false, session_cidr: temporary.then(|| cidr.clone()),
            });
        }
    }
    for route in snapshot.routes.iter().filter(|route| route.owner.is_none()) {
        let Some(range) = parse(&route.cidr) else { continue };
        items.push(Item {
            range, cidr: route.cidr.clone(), lane: Lane::System, kind: Kind::System, label: format!("{} {}", route.source, route.cidr),
            detail: route.source.clone(), conflict: false, profile: None, origin: None, blocked: false, session_cidr: None,
        });
    }
    items
}

/// Where picking a segment zooms to: its /16, then its /24, then itself.
fn zoom_target(domain: Range, range: Range) -> Option<Range> {
    let target = [16, 24].into_iter().find(|bits| *bits > domain.prefix && *bits <= range.prefix).map_or(range, |bits| range.supernet(bits));
    (target.prefix > domain.prefix && domain.contains(target)).then_some(target)
}

/// What else claims these addresses, else the closest neighbour within a /16.
fn neighbours(item: &Item, visible: &[Item]) -> Option<(bool, String)> {
    let others: Vec<&Item> = visible.iter().filter(|other| other.lane != item.lane
        && !(item.kind == Kind::Translated && other.kind == Kind::Alias && other.profile == item.profile)
        && !(item.kind == Kind::Alias && other.profile == item.profile)).collect();
    let clashes: Vec<&str> = others.iter().filter(|other| other.range.overlaps(item.range)).map(|other| other.label.as_str()).collect();
    if !clashes.is_empty() {
        return Some((true, tf("overlaps {list}", &[("list", &clashes.join(", "))])));
    }
    let nearest = others.into_iter().min_by_key(|other| item.range.gap(other.range))?;
    let distance = item.range.gap(nearest.range);
    (distance < 65536).then(|| (false, tf("{distance} from {label}", &[("distance", &addresses(distance)), ("label", &nearest.label)])))
}

/// `only`: one block. `focus`: one connection.
#[component]
pub fn AddressMap(#[prop(optional)] focus: Option<Profile>, #[prop(optional)] only: Option<String>) -> impl IntoView {
    let store = expect_context::<Store>();
    let items = Memo::new(move |_| Arc::new(store.snapshot.with(|snapshot| snapshot.as_ref().map(|snapshot| items_of(snapshot, focus)).unwrap_or_default())));
    let blocks = Memo::new(move |_| {
        let mut found: Vec<Range> = Vec::new();
        items.with(|items| for item in items.iter().filter(|item| item.kind != Kind::System) {
            let block = item.range.block();
            if !found.contains(&block) && only.as_ref().is_none_or(|only| block.to_string() == *only) {
                found.push(block);
            }
        });
        found.sort_by_key(|block| block.start);
        found
    });
    view! {
        column(class = "map") {
            for root in move || blocks.get(), key = |root: &Range| root.to_string() {
                Ruler(root = root, items = items, focus = focus)
            }
            if move || blocks.with(Vec::is_empty) {
                {muted(t("No ranges yet."))}
                AddRange(focus = focus)
            } else {
                row(class = "legend quiet") {
                    {[("tone-system kind-system", "other"), ("tone-0 kind-direct", "direct"), ("tone-0 kind-translated", "translated"),
                        ("tone-0 kind-alias", "alias"), ("tone-0 kind-excluded", "never"), ("clash-chip", "overlap")].map(|(class, name)| view! {
                        row(class = "key") { box(class = format!("chip {class}")) text {{t(name)}} }
                    }.into_any()).into_iter().collect::<Vec<_>>()}
                }
            }
        }
    }
}

#[component]
fn Ruler(root: Range, items: Memo<Arc<Vec<Item>>>, focus: Option<Profile>) -> impl IntoView {
    let store = expect_context::<Store>();
    // Opened from "Show mapping": already zoomed to that range.
    let target = store.map_target.get_untracked().as_deref().and_then(parse)
        .filter(|target| focus.is_none() && target.block() == root && target.prefix > root.prefix);
    let path: RwSignal<Vec<Range>> = RwSignal::new(target.into_iter().collect());
    let domain = Memo::new(move |_| path.with(|path| path.last().copied()).unwrap_or(root));
    let visible = Memo::new(move |_| {
        let domain = domain.get();
        Arc::new(items.with(|items| items.iter().filter(|item| item.range.overlaps(domain)).cloned().collect::<Vec<_>>()))
    });
    let lane_name = move |lane: Lane| match lane {
        Lane::Vpn(profile) => store.name(profile),
        Lane::Aliases => t("Translated to"),
        Lane::System => t("Windows & other VPNs"),
    };
    let crumbs = move || {
        let path_now = path.get();
        std::iter::once(root).chain(path_now.iter().copied()).enumerate().map(|(depth, range)| {
            let current = depth == path_now.len();
            view! {
                {(depth > 0).then(|| said("›"))}
                Btn(class = if current { "crumb current" } else { "crumb" }, disabled = fixed(current), on:click = move |_| path.update(|path| path.truncate(depth))) {
                    {range.to_string()}
                }
            }.into_any()
        }).collect::<Vec<_>>()
    };
    let lanes = move || {
        let (visible, domain) = (visible.get(), domain.get());
        let mut vpns: Vec<Profile> = visible.iter().filter_map(|item| match item.lane { Lane::Vpn(profile) => Some(profile), _ => None }).collect();
        vpns.sort_by_key(|profile| profile.number());
        vpns.dedup();
        vpns.into_iter().map(Lane::Vpn).chain([Lane::Aliases, Lane::System]).filter(|lane| visible.iter().any(|item| item.lane == *lane)).map(|lane| {
            let segments = visible.iter().filter(|item| item.lane == lane).map(|item| {
                let at = |value: u64| (value.max(domain.start) - domain.start) as f64 / domain.size as f64 * 100.0;
                let (left, right) = (at(item.range.start), at(item.range.end()).min(100.0));
                let width = (right - left).max(0.4);
                let tone = item.profile.map_or("tone-system", tone);
                let class = format!("seg {tone} {}{}", item.kind.class(), if item.conflict { " clash" } else { "" });
                let zoom = zoom_target(domain, item.range);
                view! {
                    box(class = class, style = format!("left:{:.3}%;width:{width:.3}%", left.min(99.6)), a11y:role = Role::Image,
                        a11y:label = format!("{} · {}. {}", item.label, t(item.kind.name()), item.detail),
                        on:click = move |_| if let Some(target) = zoom { path.update(|path| path.push(target)) })
                }.into_any()
            }).collect::<Vec<_>>();
            let class = match lane { Lane::Vpn(profile) => tone(profile), Lane::Aliases => "tone-alias", Lane::System => "tone-system" };
            view! {
                row(class = "lane") {
                    text(class = format!("lane-name {class}")) {{lane_name(lane)}}
                    box(class = "track") { box(class = "track-line") {} {segments} }
                }
            }.into_any()
        }).collect::<Vec<_>>()
    };
    let rows = move || {
        let visible = visible.get();
        let mut listed: Vec<&Item> = visible.iter().filter(|item| item.kind != Kind::System).collect();
        listed.sort_by_key(|item| item.range.start);
        listed.into_iter().map(|item| {
            let class = format!("chip {} {}", item.profile.map_or("tone-system", tone), item.kind.class());
            let near = neighbours(item, &visible).map(|(clash, words)| view! { text(class = if clash { "clash-note" } else { "near-note" }) {{words}} }.into_any());
            view! {
                row(class = "neighbour") {
                    box(class = class) {} {code(item.cidr.clone())}
                    text(class = "quiet") {{format!("{} · {}", lane_name(item.lane), item.detail)}}
                    {near}
                    {item_actions(store, item)}
                }
            }.into_any()
        }).collect::<Vec<_>>()
    };
    view! {
        column(class = "panel ruler") {
            row(class = "ruler-head") {
                row(class = "crumbs", a11y:role = Role::Navigation, a11y:label = t("Zoom")) {{crumbs}}
                text(class = "quiet") {{move || addresses(domain.get().size)}}
            }
            column(class = "lanes") {{lanes}}
            row(class = "axis") {
                text {{move || address(domain.get().start)}}
                text {{move || address(domain.get().start + domain.get().size / 2)}}
                text {{move || address(domain.get().end() - 1)}}
            }
            column(class = "neighbours") {{rows}}
            AddRange(focus = focus)
        }
    }
}

/// Keep, exclude, remove or re-alias one range, by where it came from.
fn item_actions(store: Store, item: &Item) -> AnyView {
    let Some(profile) = item.profile else { return ().into_any() };
    let busy = sig(move || store.task.is_busy());
    if let Some(cidr) = item.session_cidr.clone() {
        let tag = matches!(item.kind, Kind::Alias | Kind::Translated).then(|| origin_tag(Origin::Session));
        return view! {
            row(class = "row end") {
                {tag}
                Btn(class = "link danger", disabled = busy, on:click = move |_| store.edit_range(profile, "deleteSession", cidr.clone())) {{t("Delete mapping")}}
            }
        }.into_any();
    }
    let actions: &[(&str, &'static str)] = match (item.kind, item.origin) {
        (Kind::Alias | Kind::System, _) => return ().into_any(),
        (Kind::Excluded, _) => &[("Remove", "unexclude")],
        (_, Some(Origin::Manual)) => &[("Remove", "unpin"), ("Exclude", "exclude")],
        (_, Some(Origin::Learned)) => &[("Keep", "pin"), ("Exclude", "exclude")],
        _ => &[("Exclude", "exclude")],
    };
    let mut buttons = actions.iter().map(|(name, action)| {
        let (cidr, action) = (item.cidr.clone(), *action);
        view! { Btn(class = "link", disabled = busy, on:click = move |_| store.edit_range(profile, action, cidr.clone())) {{t(name)}} }.into_any()
    }).collect::<Vec<_>>();
    if item.blocked && item.kind == Kind::Translated {
        let cidr = item.cidr.clone();
        buttons.push(view! { Btn(class = "link", disabled = busy, on:click = move |_| store.release_alias(profile, cidr.clone())) {{t("Pick a new alias")}} }.into_any());
    }
    view! { row(class = "row end") {{buttons}} }.into_any()
}

#[component]
fn AddRange(focus: Option<Profile>) -> impl IntoView {
    let store = expect_context::<Store>();
    let editable = Memo::new(move |_| store.profiles.with(|profiles| profiles.iter()
        .filter(|profile| profile.connection.is_some() && focus.is_none_or(|focus| focus == profile.id))
        .map(|profile| (profile.id.to_string(), profile.name.clone())).collect::<Vec<_>>()));
    let chosen = RwSignal::new_local(editable.with_untracked(|list| list.first().map(|(id, _)| id.clone())).unwrap_or_default());
    let cidr = RwSignal::new_local(String::new());
    let target = move || chosen.with(|chosen| editable.with(|list| list.iter().find(|(id, _)| id == chosen).or(list.first())
        .and_then(|(id, _)| id.parse::<Profile>().ok())));
    let ready = sig(move || !store.task.is_busy() && target().is_some() && cidr.with(|cidr| parse(cidr).is_some()));
    let submit = move |action: &'static str| {
        if let Some(profile) = untrack(target).filter(|_| ready.get_untracked()) {
            store.edit_range(profile, action, cidr.get_untracked().trim().to_owned());
            cidr.set(String::new());
        }
    };
    view! {
        if move || !editable.with(Vec::is_empty) {
            row(class = "row add-range") {
                if move || editable.with(Vec::len) > 1 { Pick(value = chosen, options = sig(move || editable.get()), label = t("Connection")) }
                TextBox(value = cidr, label = t("Range"), placeholder = "10.20.0.0/16", class = "mono", on_enter = UnsyncCallback::new(move |()| submit("pin")))
                Btn(class = "ghost", disabled = sig(move || !ready.get()), on:click = move |_| submit("pin")) {{t("Always route")}}
                Btn(class = "ghost", disabled = sig(move || !ready.get()), on:click = move |_| submit("exclude")) {{t("Never route")}}
            }
        }
    }
}

/// The Routes tab: this connection's map, its ranges, what was learned, and the user's own rules.
#[component]
pub fn RoutesTab(profile: Profile) -> impl IntoView {
    let store = expect_context::<Store>();
    let busy = sig(move || store.task.is_busy());
    let view = Memo::new(move |_| store.profiles.with(|profiles| profiles.iter().find(|known| known.id == profile).cloned()));
    let mappings = Memo::new(move |_| store.snapshot.with(|snapshot| snapshot.iter().flat_map(|snapshot| &snapshot.mappings)
        .filter(|row| row.mapping.profile == profile).cloned().collect::<Vec<_>>()));
    let learned = Memo::new(move |_| store.learned.with(|learned| learned.get(&profile).map(|learned| learned.networks.clone()).unwrap_or_default()));
    let act = move |name: &str, class: &'static str, action: &'static str, cidr: String| {
        let name = t(name);
        view! { Btn(class = class, disabled = busy, on:click = move |_| store.edit_range(profile, action, cidr.clone())) {{name}} }.into_any()
    };
    let in_use = move || mappings.get().into_iter().map(|MappingView { mapping: row, origin }| {
        let original = row.original.clone();
        let mut notes = Vec::new();
        if !row.conflicts.is_empty() {
            notes.push(muted(tf("Clashes with {list}", &[("list", &row.conflicts.join(", "))])));
        }
        if origin == Origin::Session {
            notes.push(act("Delete mapping", "link danger", "deleteSession", original.clone()));
        }
        if let Some(reason) = &row.blocked {
            let reason = tr(reason);
            notes.push(view! { text(class = "warn") {{reason}} }.into_any());
            if row.alias.is_some() {
                notes.push(view! { Btn(class = "link", disabled = busy, on:click = move |_| store.release_alias(profile, original.clone())) {{t("Pick a new alias")}} }.into_any());
            }
        }
        let reach = row.alias.map_or_else(|| muted(t("same address")), |alias| view! { text(class = "code alias") {{alias}} }.into_any());
        view! {
            row(class = "table-row ranges") {
                {code(row.original)} box {{origin_tag(origin)}} {reach} column(class = "notes") {{notes}}
            }
        }.into_any()
    }).collect::<Vec<_>>();
    let found = move || learned.get().into_iter().map(|row| view! {
        row(class = "list-row") {
            {code(row.cidr.clone())}
            text(class = "quiet") {{format!("{} · {}", super::i18n::count(row.hits as usize, "{n} hit", "{n} hits"), row.hosts.iter().take(3).cloned().collect::<Vec<_>>().join(", "))}}
            row(class = "row end") {{act("Keep", "link", "pin", row.cidr.clone())} {act("Exclude", "link", "exclude", row.cidr.clone())}}
        }
    }.into_any()).collect::<Vec<_>>();
    let overrides = move || {
        let Some(view) = view.get() else { return Vec::new() };
        let form = view.connection.as_ref();
        let permanent = form.into_iter().flat_map(|form| &form.networks).map(|cidr| (cidr, "tag manual", "always", "unpin"))
            .chain(form.into_iter().flat_map(|form| &form.excluded).map(|cidr| (cidr, "tag excluded", "never", "unexclude")));
        let mut rows: Vec<AnyView> = permanent.map(|(cidr, class, name, action)| view! {
            row(class = "list-row") {{code(cidr.clone())} text(class = class) {{t(name)}} row(class = "row end") {{act("Remove", "link", action, cidr.clone())}}}
        }.into_any()).collect();
        let temporary = view.session_networks.iter().map(|cidr| (cidr, "tag session", "this session"))
            .chain(view.session_excluded.iter().map(|cidr| (cidr, "tag excluded", "direct this session")));
        rows.extend(temporary.map(|(cidr, class, name)| {
            let host = cidr.trim_end_matches("/32").to_owned();
            view! {
                row(class = "list-row") {
                    {code(cidr.clone())} text(class = class) {{t(name)}}
                    row(class = "row end") {
                        Btn(class = "link", disabled = busy, on:click = move |_| {
                            let host = host.clone();
                            store.change("route-via", move |controller| controller.route_via(profile, &host, "save"));
                        }) {{t("Save permanently")}}
                        {act("Delete mapping", "link danger", "deleteSession", cidr.clone())}
                    }
                }
            }.into_any()
        }));
        if rows.is_empty() {
            rows.push(muted(t("None.")));
        }
        rows
    };
    view! {
        column(class = "stack") {
            AddressMap(focus = profile)
            column(class = "panel") {
                box(class = "h2") {{t("Ranges in use")}}
                if move || mappings.with(Vec::is_empty) { {muted(t("None."))} } else {
                    column(class = "table") {
                        row(class = "table-head ranges") { text {{t("Range")}} text {{t("From")}} text {{t("Reach it at")}} text {{t("Notes")}} }
                        {in_use}
                    }
                }
            }
            column(class = "panel") {
                box(class = "h2") {{t("Learned")}}
                if move || learned.with(Vec::is_empty) { {muted(t("Nothing yet."))} } else { column(class = "list") {{found}} }
            }
            column(class = "panel") {
                box(class = "h2") {{t("Overrides")}}
                column(class = "list") {{overrides}}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{super::state::sample, *};

    fn row(slot: u16, original: &str, alias: Option<&str>) -> MappingView {
        let mapping = Mapping { profile: format!("vpn{slot}").parse().unwrap(), original: original.into(), alias: alias.map(str::to_owned), conflicts: Vec::new(), blocked: None };
        MappingView { mapping, origin: Origin::Manual }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            profiles: vec![sample(1, "idle"), sample(2, "idle")],
            mappings: vec![row(1, "10.4.0.0/16", None), row(2, "10.4.8.0/24", Some("100.64.8.0/24"))],
            routes: vec![RouteView { cidr: "10.5.0.0/16".into(), source: "Ethernet".into(), owner: None }],
            can_add: true, groups: Vec::new(), inventory_error: None, leftovers: Vec::new(),
        }
    }

    #[test]
    fn blocks_count_ranges_and_aliases_in_address_order() {
        let snapshot = snapshot();
        assert_eq!(blocks_of(&snapshot.mappings, &snapshot.profiles), [("10.0.0.0/8".to_owned(), 2), ("100.64.0.0/10".to_owned(), 1)]);
    }

    #[test]
    fn overlaps_and_neighbours_are_named_but_an_own_alias_is_not() {
        let items = items_of(&snapshot(), None);
        assert_eq!(items.len(), 4);
        let translated = items.iter().find(|item| item.kind == Kind::Translated).unwrap();
        assert_eq!(neighbours(translated, &items), Some((true, "overlaps VPN 1 10.4.0.0/16".into())));
        let alias = items.iter().find(|item| item.kind == Kind::Alias).unwrap();
        assert_eq!(neighbours(alias, &items), None);
        assert_eq!(items_of(&snapshot(), Some("vpn1".parse().unwrap())).iter().filter(|item| item.kind != Kind::System).count(), 1);
    }

    #[test]
    fn picking_a_segment_zooms_in_steps() {
        let range = |cidr: &str| parse(cidr).unwrap();
        let step = |domain: &str, target: &str| zoom_target(range(domain), range(target)).map(|range| range.to_string());
        assert_eq!(step("10.0.0.0/8", "10.4.8.0/26").as_deref(), Some("10.4.0.0/16"));
        assert_eq!(step("10.4.0.0/16", "10.4.8.0/26").as_deref(), Some("10.4.8.0/24"));
        assert_eq!(step("10.4.8.0/24", "10.4.8.0/26").as_deref(), Some("10.4.8.0/26"));
        assert_eq!(step("10.4.8.0/24", "10.4.8.0/24"), None);
        assert_eq!(step("10.4.8.0/24", "10.0.0.0/8"), None);
    }
}
