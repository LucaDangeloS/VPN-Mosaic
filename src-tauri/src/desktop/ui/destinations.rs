//! "Where does this destination go?", bookmarks, recent destinations and the network tree.

use super::{
    super::*,
    cidr::inside,
    i18n::{t, tf, tr},
    icons::*,
    state::{Store, Task},
    widgets::*,
};
use zgui::{
    prelude::*,
    reactive::{spawn_detached, StoredValue, UnsyncCallback},
};

/// Inspects one destination and keeps the answer current. The tray and the main window use the
/// same inspection, session rules and Windows acknowledgements.
#[derive(Clone, Copy)]
pub struct Inspector {
    store: Store,
    task: Task,
    pub result: RwSignal<Option<Inspection>>,
    request: StoredValue<u32>,
}

impl Inspector {
    /// Call from a component: it refreshes for as long as the component is on screen.
    pub fn new(store: Store, task: Task) -> Self {
        let inspector = Self { store, task, result: RwSignal::new(None), request: StoredValue::new(0) };
        let waited = StoredValue::new(0);
        every(Duration::from_millis(800), move || {
            let Some(pending) = inspector.result.with_untracked(|result| result.as_ref().map(|result| result.pending)) else { return };
            waited.update_value(|waited| *waited += 1);
            if pending || waited.get_value() >= 6 {
                waited.set_value(0);
                inspector.refresh();
            }
        });
        effect(move |before: Option<u32>| {
            let changes = store.routes_changed.get();
            if before.is_some_and(|before| before != changes) {
                inspector.refresh();
            }
            changes
        });
        inspector
    }

    async fn look_up(self, query: String, previous: Option<Inspection>) -> Result<()> {
        let Some(id) = self.request.try_update_value(|id| { *id += 1; *id }) else { return Ok(()) };
        let mut next = self.store.run(move |controller| controller.inspect(&query)).await?;
        if self.request.try_get_value() != Some(id) {
            return Ok(());
        }
        // Refresh the route of the exact IP chosen at lookup time. A second DNS lookup might
        // return another host and move the user's action to that IP.
        if let Some(previous) = previous.filter(|previous| previous.query != previous.address && previous.address == next.address) {
            next = Inspection { query: previous.query, name: previous.name, dns: previous.dns, ..next };
        }
        self.result.set(Some(next));
        Ok(())
    }

    pub fn inspect(self, query: String) {
        self.task.perform("inspect", self.look_up(query, None), || ());
    }

    fn refresh(self) {
        if let Some(result) = self.result.get_untracked() {
            spawn_detached(async move {
                let _ = self.look_up(result.address.clone(), Some(result)).await;
            });
        }
    }

    pub fn clear(self) {
        self.request.update_value(|id| *id += 1);
        self.result.set(None);
    }

    /// via, direct, undo or save.
    fn change(self, profile: Profile, action: &'static str) {
        let Some(result) = self.result.get_untracked().filter(|result| !result.pending) else { return };
        self.task.perform("route-via", async move {
            let address = result.address.clone();
            self.store.run(move |controller| controller.route_via(profile, &address, action)).await?;
            self.store.routes_changed.update(|changes| *changes += 1);
            self.store.refresh().await
        }, move || self.store.settle());
    }
}

fn via(store: Store, profile: Option<Profile>) -> AnyView {
    match profile {
        Some(id) => view! { row(class = "via") {{chip(id)} text {{store.name(id)}}} }.into_any(),
        None => muted(t("Direct")),
    }
}

/// `full`: with the facts of the main window; the tray shows the address and the choices.
#[component]
pub fn InspectionView(inspector: Inspector, full: bool) -> impl IntoView {
    view! { {move || inspector.result.get().map(|result| inspection(inspector, result, full))} }
}

fn inspection(inspector: Inspector, result: Inspection, full: bool) -> AnyView {
    let store = inspector.store;
    let pending = result.pending;
    let locked = sig(move || pending || inspector.task.is_busy());
    let applying = pending.then(|| muted(t("Applying…")));
    let head = if full {
        let rule = result.rule.clone().map(|MappingView { mapping, origin }| {
            let original = mapping.original.clone();
            let alias = mapping.alias.map(|alias| view! { text {"→"} text(class = "code alias") {{alias}} }.into_any());
            let blocked = mapping.blocked.map(|reason| view! { text(class = "warn") {{tr(&reason)}} }.into_any());
            fact("Rule", view! {
                {code(mapping.original)} {alias} {origin_tag(origin)}
                Btn(class = "link", on:click = move |_| store.show_map(&original)) {{t("Show mapping")}}
                {blocked}
            }.into_any())
        });
        let name = result.name.clone().map(|name| muted(format!("· {name}")));
        let original = result.original.clone().map(|original| fact("On that network", view! {
            {code(original.clone())} box { Copy(value = original) } {muted(format!("· {}", t("this address is an alias")))}
        }.into_any()));
        let windows = match &result.windows_route {
            Some((cidr, name)) => view! { {code(cidr.clone())} text {{tf("via {name}", &[("name", name)])}} }.into_any(),
            None => said(t("None")),
        };
        view! {
            column(class = "facts") {
                {fact("Address", view! { {code(result.address.clone())} box { Copy(value = result.address.clone()) } {name} }.into_any())}
                {fact("Goes through", view! { {via(store, result.via)} {applying} }.into_any())}
                {original}
                {rule}
                {fact("Windows route", windows)}
                {result.dns.map(|id| fact("Name answered by", said(tf("{name} split DNS", &[("name", &store.name(id))]))))}
            }
        }.into_any()
    } else {
        view! { row(class = "row") {{code(result.address.clone())} {via(store, result.via)} {applying}} }.into_any()
    };
    let equivalents = (result.equivalents.len() > 1 || result.equivalents.iter().any(|row| row.address != result.address)).then(|| {
        let rows = result.equivalents.iter().map(|row| view! {
            row(class = "list-row") {
                {via(store, Some(row.profile))}
                text(class = if row.address == row.original { "code" } else { "code alias" }) {{row.address.clone()}}
                box { Copy(value = row.address.clone()) }
                {(!row.connected).then(|| muted(t("not connected")))}
            }
        }.into_any()).collect::<Vec<_>>();
        view! {
            column(class = "equivalents") {
                box(class = "h3") {{t("The same host on other VPNs")}}
                column(class = "list") {{rows}}
                {muted(t("Connections already open stay on the address they used."))}
            }
        }.into_any()
    });
    let rules = result.session_rules.first().map(|(owner, _)| *owner).map(|owner| {
        let lines = result.session_rules.iter().map(|(id, kind)| said(tf(
            if kind == "via" { "This session: through {name}." } else { "This session: kept off {name}." }, &[("name", &store.name(*id))]))).collect::<Vec<_>>();
        view! {
            column(class = "note") {
                {lines}
                row(class = "row") {
                    Btn(class = "ghost danger", disabled = locked, on:click = move |_| inspector.change(owner, "undo")) {{t("Delete mapping")}}
                    Btn(class = "ghost", disabled = locked, on:click = move |_| inspector.change(owner, "save")) {{t("Save permanently")}}
                }
            }
        }.into_any()
    });
    let choices = (result.original.is_none() && !result.candidates.is_empty()).then(|| {
        let current = result.via;
        let warned = result.candidates.iter().any(|candidate| !candidate.eligible);
        let buttons = result.candidates.iter().map(|candidate| {
            let (id, eligible) = (candidate.profile, candidate.eligible);
            view! {
                Btn(class = "ghost", disabled = sig(move || locked.get() || current == Some(id)), on:click = move |_| inspector.change(id, "via")) {
                    {chip(id)} text {{format!("{}{}", store.name(id), if eligible { "" } else { " ⚠" })}}
                }
            }.into_any()
        }).collect::<Vec<_>>();
        let direct = current.filter(|_| !result.session_rules.iter().any(|(_, kind)| kind == "direct")).map(|id| view! {
            Btn(class = "ghost", disabled = locked, on:click = move |_| inspector.change(id, "direct")) {{t("Keep direct")}}
        }.into_any());
        view! {
            column(class = "route-via") {
                {full.then(|| view! { box(class = "h3") {{t("Route via")}} }.into_any())}
                {result.public.then(|| muted(t("A public address can serve several sites: the rule applies to all of them.")))}
                row(class = "row") {{buttons} {direct}}
                {warned.then(|| muted(format!("⚠ {}", t("This VPN may not route this address."))))}
                {muted(t("Applies to new connections this session. Delete the mapping at any time or save it permanently."))}
            }
        }.into_any()
    });
    view! { column(class = "inspection") {{head} {equivalents} {rules} {choices}} }.into_any()
}

fn ago(milliseconds: u64) -> String {
    match unix_millis().saturating_sub(milliseconds) / 1000 {
        0..5 => t("just now"),
        seconds @ 5..60 => tf("{n} s ago", &[("n", &seconds)]),
        seconds => tf("{n} min ago", &[("n", &(seconds / 60))]),
    }
}

/// Where each bookmark goes now. `None`: it could not be resolved.
type Paths = HashMap<String, Option<Option<Profile>>>;

/// Resolves bookmarked names every minute and asks for the routes every five seconds.
fn bookmark_routes(store: Store) -> RwSignal<Paths> {
    let paths: RwSignal<Paths> = RwSignal::new(HashMap::new());
    let known: RwSignal<HashMap<String, Option<Ipv4Addr>>> = RwSignal::new(HashMap::new());
    let sessions = Memo::new(move |_| store.sessions.with(|sessions| sessions.iter().filter(|session| session.state == "connected")
        .map(|session| (session.profile, session.mode.clone())).collect::<Vec<_>>()));
    let refresh = move || {
        let Some(known) = known.try_get_untracked().filter(|known| !known.is_empty()) else { return };
        spawn_detached(async move {
            let addresses = known.values().flatten().copied().collect::<Vec<_>>();
            let routes = store.run(move |controller| bookmark_paths(controller, addresses)).await.unwrap_or_default();
            paths.set(known.into_iter().map(|(query, address)| (query, address.and_then(|address| routes.get(&address).copied()))).collect());
        });
    };
    let resolve = move || {
        if sessions.with_untracked(Vec::is_empty) {
            return;
        }
        let queries: Vec<String> = store.bookmarks.with_untracked(|rows| rows.iter().map(|row| row.query.clone()).collect());
        let ui = ui();
        // A few at a time: one slow name must not hold up the others.
        std::thread::spawn(move || {
            let queue = Mutex::new(queries.into_iter());
            std::thread::scope(|scope| for _ in 0..4 {
                scope.spawn(|| while let Some(query) = queue.lock().ok().and_then(|mut queue| queue.next()) {
                    let address = bookmark_address(query.clone()).ok();
                    super::post(&ui, move || {
                        known.update(|known| { known.insert(query, address); });
                        refresh();
                    });
                });
            });
        });
    };
    effect(move |_: Option<()>| {
        sessions.track();
        store.bookmarks.track();
        paths.set(HashMap::new());
        known.set(HashMap::new());
        resolve();
    });
    effect(move |before: Option<u32>| {
        let changes = store.routes_changed.get();
        if before.is_some() {
            refresh();
        }
        changes
    });
    every(Duration::from_secs(5), refresh);
    every(Duration::from_secs(60), resolve);
    paths
}

fn contains(needle: &str, values: &[Option<&str>]) -> bool {
    needle.is_empty() || values.iter().flatten().any(|value| value.to_lowercase().contains(needle))
}

#[component]
pub fn DestinationsPage() -> impl IntoView {
    let store = expect_context::<Store>();
    let inspector = Inspector::new(store, store.task);
    let query = RwSignal::new_local(String::new());
    let lookup = RwSignal::new(String::new());
    let editing: RwSignal<Option<Bookmark>> = RwSignal::new(None);
    let busy = sig(move || store.task.is_busy());
    let found = Memo::new(move |_| inspector.result.with(Option::is_some));
    let bookmark = Memo::new(move |_| store.bookmarks.with(|rows| rows.iter().find(|row| lookup.with(|lookup| *lookup == row.query)).cloned()));
    let pick = UnsyncCallback::new(move |value: String| {
        query.set(value.clone());
        lookup.set(value.clone());
        editing.set(None);
        inspector.clear();
        inspector.inspect(value);
    });
    let submit = move || {
        let value = query.with_untracked(|query| query.trim().to_owned());
        if !value.is_empty() && store.task.busy.with_untracked(Option::is_none) {
            pick.run(value);
        }
    };
    view! {
        row(class = "page-head") {
            column(class = "page-title") { text(class = "eyebrow") {{t("Network")}} box(class = "h1") {{t("Destinations")}} }
        }
        column(class = "stack") {
            column(class = "panel") {
                box(class = "h2") {{t("Where does this destination go?")}}
                row(class = "row lookup") {
                    {icon(SEARCH, 16)}
                    TextBox(value = query, label = t("Destination"), placeholder = "10.42.0.18 · intranet.corp.example", class = "wide",
                        on_enter = UnsyncCallback::new(move |()| submit()))
                    Btn(class = "action small", disabled = sig(move || busy.get() || query.with(|query| query.trim().is_empty())), on:click = move |_| submit()) {{t("Inspect")}}
                }
                InspectionView(inspector = inspector, full = true)
                if move || found.get() {
                    row(class = "row") {
                        Btn(class = "link", on:click = move |_| editing.set(Some(bookmark.get_untracked()
                            .unwrap_or_else(|| Bookmark { query: lookup.get_untracked(), ..Bookmark::default() })))) {
                            {move || if bookmark.with(Option::is_some) { icon(BOOKMARK_CHECK, 15) } else { icon(BOOKMARK, 15) }}
                            text {{move || t(if bookmark.with(Option::is_some) { "Edit bookmark" } else { "Add bookmark" })}}
                        }
                        Btn(class = "link", on:click = move |_| { inspector.clear(); editing.set(None); query.set(String::new()); }) {{t("Close")}}
                    }
                    {move || editing.get().map(|entry| view! { BookmarkEditor(entry = entry, editing = editing) }.into_any())}
                }
            }
            Bookmarks(pick = pick)
            RecentDestinations(pick = pick)
        }
    }
}

#[component]
fn BookmarkEditor(entry: Bookmark, editing: RwSignal<Option<Bookmark>>) -> impl IntoView {
    let store = expect_context::<Store>();
    let (label, tags) = (RwSignal::new_local(entry.label), RwSignal::new_local(entry.tags));
    let (query, shown) = (entry.query.clone(), entry.query);
    let others = { let query = query.clone(); move || store.bookmarks.with_untracked(|rows| rows.iter().filter(|row| row.query != query).cloned().collect::<Vec<_>>()) };
    let saved = store.bookmarks.with_untracked(|rows| rows.iter().any(|row| row.query == query));
    let save = UnsyncCallback::new({ let others = others.clone(); move |()| {
        let mut rows = others();
        rows.insert(0, Bookmark { query: query.clone(), label: label.get_untracked().trim().to_owned(), tags: tags.get_untracked().trim().to_owned() });
        store.save_bookmarks(rows);
        editing.set(None);
    } });
    view! {
        row(class = "row bookmark-edit") {
            {code(shown)}
            TextBox(value = label, label = t("Name"), placeholder = t("Name"), on_enter = save)
            TextBox(value = tags, label = t("Tags"), placeholder = t("Tags"), on_enter = save)
            Btn(class = "action small", on:click = move |_| save.run(())) {{t("Save")}}
            {saved.then(|| { let others = others.clone(); view! {
                Btn(class = "ghost danger", on:click = move |_| { store.save_bookmarks(others()); editing.set(None); }) {{t("Remove")}}
            }.into_any() })}
            Btn(class = "ghost", on:click = move |_| editing.set(None)) {{t("Cancel")}}
        }
    }
}

#[component]
fn Bookmarks(pick: UnsyncCallback<String>) -> impl IntoView {
    let store = expect_context::<Store>();
    let filter = RwSignal::new_local(String::new());
    let paths = bookmark_routes(store);
    let connected = Memo::new(move |_| store.sessions.with(|sessions| sessions.iter().any(|session| session.state == "connected")));
    let rows = move || {
        let needle = filter.with(|filter| filter.trim().to_lowercase());
        store.bookmarks.get().into_iter().filter(|entry| contains(&needle, &[Some(&entry.label), Some(&entry.tags), Some(&entry.query)])).map(|entry| {
            let query = entry.query.clone();
            let path = move || if !connected.get() { via(store, None) } else {
                match paths.with(|paths| paths.get(&query).copied()) {
                    None => muted(t("Checking…")),
                    Some(None) => muted(t("Unknown")),
                    Some(Some(profile)) => via(store, profile),
                }
            };
            let (opened, removed) = (entry.query.clone(), entry.query.clone());
            let Bookmark { query: address, label, tags } = entry;
            let named = !label.is_empty();
            let title = if named { label } else { address.clone() };
            view! {
                row(class = "list-row") {
                    Btn(class = "link", on:click = move |_| pick.run(opened.clone())) {
                        {icon(BOOKMARK, 14)} text {{title}}
                    }
                    box(class = "bookmark-path") {{path}}
                    {named.then(|| code(address))}
                    {muted(tags)}
                    row(class = "row end") {
                        Btn(class = "link", disabled = sig(move || store.task.is_busy()), on:click = move |_|
                            store.save_bookmarks(store.bookmarks.with_untracked(|rows| rows.iter().filter(|row| row.query != removed).cloned().collect()))) {{t("Remove")}}
                    }
                }
            }.into_any()
        }).collect::<Vec<_>>()
    };
    view! {
        if move || !store.bookmarks.with(Vec::is_empty) {
            column(class = "panel") {
                row(class = "traffic-head") {
                    box(class = "h2") {{t("Bookmarks")}}
                    TextBox(value = filter, label = t("Search bookmarks"), placeholder = t("Search bookmarks"), class = "search")
                }
                column(class = "list") {{rows.clone()}}
            }
        }
    }
}

#[component]
fn RecentDestinations(pick: UnsyncCallback<String>) -> impl IntoView {
    let store = expect_context::<Store>();
    let recent: RwSignal<Vec<Recent>> = RwSignal::new(Vec::new());
    let vpn_only = RwSignal::new(false);
    let filter = RwSignal::new_local(String::new());
    let enabled = Memo::new(move |_| store.preferences.with(|preferences| preferences.recent_destinations));
    let connected = Memo::new(move |_| store.sessions.with(|sessions| sessions.iter().any(|session| session.state == "connected")));
    let load = move || {
        if !(enabled.get_untracked() && connected.get_untracked()) {
            return recent.set(Vec::new());
        }
        spawn_detached(async move {
            if let Ok(rows) = store.run(|controller| Ok(controller.recent_destinations())).await {
                if recent.try_with_untracked(|known| *known != rows) == Some(true) {
                    recent.set(rows);
                }
            }
        });
    };
    effect(move |_: Option<()>| {
        enabled.track();
        connected.track();
        load();
    });
    every(Duration::from_secs(2), load);
    let shown = Memo::new(move |_| {
        let needle = filter.with(|filter| filter.trim().to_lowercase());
        recent.with(|rows| rows.iter().filter(|row| !vpn_only.get() || row.via.is_some()).filter(|row| {
            let path = row.via.map_or_else(|| t("Direct"), |id| store.name(id));
            contains(&needle, &[row.name.as_deref(), Some(&row.address), row.original.as_deref(), Some(&row.application), Some(&path)])
        }).cloned().collect::<Vec<_>>())
    });
    let hide = move |address: Option<String>| spawn_detached(async move {
        let gone = address.clone();
        if store.run(move |controller| hide_destination(controller, address)).await.is_ok() {
            recent.update(|rows| rows.retain(|row| gone.as_ref().is_some_and(|gone| *gone != row.address)));
        }
    });
    let rows = move || shown.get().into_iter().map(|row| {
        let (inspected, hidden) = (row.address.clone(), row.address.clone());
        view! {
            row(class = "table-row recent") {
                column {
                    {row.name.clone().map(said)}
                    {code(format!("{}:{}", row.address, row.port))}
                    {row.original.as_ref().map(|original| muted(tf("stands for {original}", &[("original", original)])))}
                }
                {said(row.application.clone())}
                {via(store, row.via)}
                {muted(ago(row.last_seen))}
                row(class = "row end") {
                    Btn(class = "link", on:click = move |_| pick.run(inspected.clone())) {{t("Inspect")}}
                    Btn(class = "link", on:click = move |_| hide(Some(hidden.clone()))) {{t("Hide")}}
                }
            }
        }.into_any()
    }).collect::<Vec<_>>();
    let empty = move || {
        if !enabled.get() {
            Some("Recent destinations are off in Settings.")
        } else if !connected.get() {
            Some("Shown while a VPN is connected. Kept in memory for five minutes.")
        } else if shown.with(Vec::is_empty) {
            Some(if recent.with(Vec::is_empty) { "Nothing yet." } else { "No matches" })
        } else {
            None
        }
    };
    view! {
        column(class = "panel") {
            row(class = "traffic-head") {
                box(class = "h2") {{t("Recent destinations")}}
                row(class = "row") {
                    if move || enabled.get() && connected.get() {
                        TextBox(value = filter, label = t("Search destinations"), placeholder = t("Search destinations"), class = "search")
                    }
                    Tick(checked = sig(move || vpn_only.get()), on_change = UnsyncCallback::new(move |on| vpn_only.set(on))) {{t("Only through VPNs")}}
                    Btn(class = "ghost tiny", disabled = sig(move || recent.with(Vec::is_empty)), on:click = move |_| hide(None)) {{t("Clear")}}
                }
            }
            {move || match empty() {
                Some(reason) => muted(t(reason)),
                None => view! {
                    column(class = "table") {
                        row(class = "table-head recent") {
                            text {{t("Destination")}} text {{t("Application")}} text {{t("Path")}} text {{t("Seen")}} text {""}
                        }
                        {rows}
                    }
                }.into_any(),
            }}
        }
        NetworkTree(recent = recent, pick = pick)
    }
}

/// Windows → VPN → range → hosts seen recently.
#[component]
fn NetworkTree(recent: RwSignal<Vec<Recent>>, pick: UnsyncCallback<String>) -> impl IntoView {
    let store = expect_context::<Store>();
    let filter = RwSignal::new_local(String::new());
    let needle = Memo::new(move |_| filter.with(|filter| filter.trim().to_lowercase()));
    // What the user folded or unfolded; connected VPNs start open.
    let folds: StoredValue<HashMap<Profile, RwSignal<bool>>> = StoredValue::new(HashMap::new());
    let owner = Owner::current().expect("components run in a scope");
    let tree = move || {
        let needle = needle.get();
        let mappings = store.snapshot.with(|snapshot| snapshot.as_ref().map(|snapshot| snapshot.mappings.clone()).unwrap_or_default());
        store.profiles.get().iter().filter_map(|profile| {
            let id = profile.id;
            let connected = profile.managed.state == "connected";
            let mine = contains(&needle, &[Some(&profile.name)]);
            let rows = recent.with(|recent| mappings.iter().filter(|row| row.mapping.profile == id).filter_map(|MappingView { mapping: range, .. }| {
                let hosts: Vec<Recent> = recent.iter().filter(|host| host.via == Some(id) && inside(&host.address, range.alias.as_ref().unwrap_or(&range.original))).cloned().collect();
                let shown = mine || contains(&needle, &[Some(&range.original), range.alias.as_deref()]) || hosts.iter().any(|host|
                    contains(&needle, &[Some(&host.address), host.name.as_deref(), host.original.as_deref(), Some(&host.application)]));
                shown.then(|| (range.clone(), hosts))
            }).collect::<Vec<_>>());
            if rows.is_empty() && !mine {
                return None;
            }
            let open = if needle.is_empty() {
                folds.try_update_value(|folds| *folds.entry(id).or_insert_with(|| owner.with(|| RwSignal::new(connected))))?
            } else {
                RwSignal::new(true)
            };
            let heading = view! { row(class = "row") {{via(store, Some(id))} {muted(format!("· {}", t(if connected { "Online" } else { "Offline" })))}} }.into_any();
            Some(view! {
                Fold(open = open, heading = heading) {
                    column(class = "tree-level") {
                        {rows.iter().map(|(range, hosts)| tree_range(range, hosts, pick)).collect::<Vec<_>>()}
                        {rows.is_empty().then(|| muted(t("No ranges yet.")))}
                    }
                }
            }.into_any())
        }).collect::<Vec<_>>()
    };
    view! {
        column(class = "panel") {
            row(class = "traffic-head") {
                box(class = "h2") {{t("Network tree")}}
                TextBox(value = filter, label = t("Search"), placeholder = t("Search"), class = "search")
            }
            column(class = "tree") {
                text(class = "strong") {"Windows"}
                column(class = "tree-level") {{tree}}
            }
        }
    }
}

fn tree_range(range: &Mapping, hosts: &[Recent], pick: UnsyncCallback<String>) -> AnyView {
    let alias = range.alias.clone().map(|alias| view! { text {"→"} text(class = "code alias") {{alias}} }.into_any());
    let hosts = hosts.iter().cloned().map(|host| {
        let address = host.address.clone();
        let mut about: Vec<String> = Vec::new();
        about.extend(host.name.as_ref().map(|_| host.address.clone()));
        about.extend(host.original.as_ref().map(|original| format!("({original})")));
        about.push(format!("· {}", host.application));
        view! {
            row(class = "row") {
                Btn(class = "link", on:click = move |_| pick.run(address.clone())) {{host.name.clone().unwrap_or_else(|| host.address.clone())}}
                {muted(about.join(" "))}
            }
        }.into_any()
    }).collect::<Vec<_>>();
    let nested = (!hosts.is_empty()).then(|| view! { column(class = "tree-level") {{hosts}} }.into_any());
    view! { column(class = "tree-range") { row(class = "row") {{code(range.original.clone())} {alias}} {nested} } }.into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_ignore_case_and_missing_values() {
        assert!(contains("corp", &[None, Some("Intranet.CORP.example")]));
        assert!(contains("", &[]));
        assert!(!contains("corp", &[None, Some("10.0.0.1")]));
    }

    #[test]
    fn times_are_rounded() {
        assert_eq!(ago(unix_millis()), "just now");
        assert_eq!(ago(unix_millis() - 30_500), "30 s ago");
        assert_eq!(ago(unix_millis() - 121_000), "2 min ago");
    }
}
