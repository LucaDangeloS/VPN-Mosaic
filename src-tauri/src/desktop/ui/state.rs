//! What the windows show, and what happens when it changes. Lives above every window, so it goes
//! on (prompts, groups, events) while they are hidden.
//!
//! Nothing here waits for a frame: the poller thread reads the session files and posts the
//! results, and `Store::settle` decides what follows from them.

use super::{
    super::*,
    events::{Entry, Journal},
    i18n::tr,
};
use std::{
    future::Future,
    sync::atomic::{AtomicUsize, Ordering},
};
use zgui::{prelude::*, reactive::StoredValue};

/// Controller calls the interface is waiting for.
static WAITING: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Tab {
    Session,
    Routes,
    Dns,
    Settings,
    Log,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Page {
    Overview,
    Groups,
    Destinations,
    /// One address block, or all of them.
    Map(Option<String>),
    Dns,
    Events,
    New,
    Profile(Profile),
}

/// Members of a group still to connect.
#[derive(Clone, Debug, PartialEq)]
pub struct Queue {
    pub group: String,
    pub pending: Vec<Profile>,
}

/// A question that must be answered before going on.
#[derive(Clone, Debug, PartialEq)]
pub enum Confirm {
    Quit(usize),
    RemoveConnection(Profile, String),
    RemoveGroup(usize, String),
}

pub fn active(state: &str) -> bool {
    ACTIVE.contains(&state)
}

pub fn state_name(state: &str) -> &'static str {
    match state {
        "starting" => "Connecting",
        "connected" => "Online",
        "stopping" => "Disconnecting",
        "failed" => "Failed",
        _ => "Offline",
    }
}

/// One piece of work at a time, with its error on screen. The main window and the tray each have one.
#[derive(Clone, Copy)]
pub struct Task {
    pub busy: RwSignal<Option<String>>,
    pub error: RwSignal<String>,
}

impl Task {
    pub fn new() -> Self {
        Self { busy: RwSignal::new(None), error: RwSignal::new(String::new()) }
    }

    pub fn is_busy(self) -> bool {
        self.busy.with(Option::is_some)
    }

    /// Runs to its end even if the page that started it closes.
    pub fn perform(self, name: impl Into<String>, work: impl Future<Output = Result<()>> + 'static, after: impl FnOnce() + 'static) {
        self.busy.set(Some(name.into()));
        self.error.set(String::new());
        zgui::reactive::spawn_detached(async move {
            if let Err(error) = work.await {
                self.error.set(tr(&error));
            }
            self.busy.set(None);
            after();
        });
    }
}

#[derive(Clone, Copy)]
pub struct Store {
    controller: StoredValue<Arc<Controller>>,
    /// Counts up to build the windows again: another language or saved options.
    pub epoch: RwSignal<u32>,
    pub snapshot: RwSignal<Option<Arc<Snapshot>>>,
    pub sessions: RwSignal<Vec<Session>>,
    /// The snapshot's connections with their newest session state.
    pub profiles: Memo<Arc<Vec<ProfileView>>>,
    pub traffic: RwSignal<Arc<Vec<TrafficView>>>,
    pub page: RwSignal<Option<Page>>,
    pub tab: RwSignal<Tab>,
    /// The range the address map opens zoomed to.
    pub map_target: RwSignal<Option<String>>,
    pub task: Task,
    pub review: RwSignal<Option<(Profile, Review)>>,
    pub queue: RwSignal<Option<Queue>>,
    pub learned: RwSignal<HashMap<Profile, Learned>>,
    pub about: RwSignal<bool>,
    pub confirm: RwSignal<Option<Confirm>>,
    pub preferences: RwSignal<Preferences>,
    /// Windows is in dark mode; `Shell::follow_system` keeps it current.
    pub system_dark: RwSignal<bool>,
    pub backends: RwSignal<Backends>,
    pub bookmarks: RwSignal<Vec<Bookmark>>,
    pub events: RwSignal<Vec<Entry>>,
    /// Counts up when a destination's route was changed here.
    pub routes_changed: RwSignal<u32>,
    journal: StoredValue<Journal>,
    asking: StoredValue<Option<Profile>>,
    state_key: StoredValue<String>,
}

impl Store {
    pub fn new(controller: Arc<Controller>) -> Self {
        let settings = controller.settings().unwrap_or_default();
        let snapshot: RwSignal<Option<Arc<Snapshot>>> = RwSignal::new(None);
        let sessions: RwSignal<Vec<Session>> = RwSignal::new(Vec::new());
        Self {
            controller: StoredValue::new(controller),
            epoch: RwSignal::new(0),
            system_dark: RwSignal::new(super::native::system_dark()),
            snapshot,
            sessions,
            profiles: Memo::new(move |_| {
                let sessions = sessions.get();
                let mut profiles = snapshot.with(|snapshot| snapshot.as_ref().map(|found| found.profiles.clone()).unwrap_or_default());
                for profile in &mut profiles {
                    if let Some(session) = sessions.iter().find(|session| session.profile == profile.id) {
                        profile.managed = session.clone();
                    }
                }
                Arc::new(profiles)
            }),
            traffic: RwSignal::new(Arc::default()),
            page: RwSignal::new(None),
            tab: RwSignal::new(Tab::Session),
            map_target: RwSignal::new(None),
            task: Task::new(),
            review: RwSignal::new(None),
            queue: RwSignal::new(None),
            learned: RwSignal::new(HashMap::new()),
            about: RwSignal::new(false),
            confirm: RwSignal::new(None),
            preferences: RwSignal::new(settings.preferences),
            backends: RwSignal::new(backends()),
            bookmarks: RwSignal::new(settings.bookmarks),
            events: RwSignal::new(Vec::new()),
            routes_changed: RwSignal::new(0),
            journal: StoredValue::new(Journal::default()),
            asking: StoredValue::new(None),
            state_key: StoredValue::new(String::new()),
        }
    }

    pub fn controller(self) -> Arc<Controller> {
        self.controller.get_value()
    }

    /// Controller work off the UI thread: it reads files and the route table, and may wait.
    pub async fn run<T: Send + 'static>(self, work: impl FnOnce(&Controller) -> Result<T> + Send + 'static) -> Result<T> {
        /// While one is out, `poll` keeps a hidden window awake for the answer.
        struct Waiting;
        impl Drop for Waiting {
            fn drop(&mut self) {
                WAITING.fetch_sub(1, Ordering::Relaxed);
            }
        }
        WAITING.fetch_add(1, Ordering::Relaxed);
        let _waiting = Waiting;
        let controller = self.controller();
        blocking(move || work(&controller)).await
    }

    pub fn perform(self, name: impl Into<String>, work: impl Future<Output = Result<()>> + 'static) {
        self.task.perform(name, work, move || self.settle());
    }

    /// Controller work followed by a fresh snapshot: how nearly every change is made.
    pub fn change(self, name: &str, work: impl FnOnce(&Controller) -> Result<()> + Send + 'static) {
        self.perform(name, async move {
            self.run(work).await?;
            self.refresh().await
        });
    }

    pub async fn refresh(self) -> Result<()> {
        let snapshot = self.run(|controller| controller.snapshot()).await?;
        self.apply_snapshot(snapshot);
        Ok(())
    }

    /// A refresh nobody asked for: its errors stay off the screen.
    fn refresh_quietly(self) {
        zgui::reactive::spawn_detached(async move {
            let _ = self.refresh().await;
        });
    }

    pub fn apply_snapshot(self, snapshot: Snapshot) {
        let sessions: Vec<Session> = snapshot.profiles.iter().map(|profile| profile.managed.clone()).collect();
        self.state_key.set_value(state_key(&sessions));
        if self.sessions.with_untracked(|known| *known != sessions) {
            self.sessions.set(sessions);
        }
        if self.snapshot.with_untracked(|known| known.as_deref() != Some(&snapshot)) {
            self.snapshot.set(Some(Arc::new(snapshot)));
        }
        self.settle();
    }

    pub fn apply_sessions(self, sessions: Vec<Session>) {
        // The plan changes when a session starts or ends.
        let key = state_key(&sessions);
        let changed = self.state_key.with_value(|known| *known != key);
        let starting = sessions.iter().any(|session| session.state == "starting");
        if self.sessions.with_untracked(|known| *known != sessions) {
            self.sessions.set(sessions);
        }
        if changed && self.snapshot.with_untracked(Option::is_some) {
            self.state_key.set_value(key);
            if !starting {
                self.refresh_quietly();
            }
        }
        self.settle();
    }

    /// Everything that follows from a new state: the event list, the page on screen, and the next
    /// member of a group.
    pub fn settle(self) {
        let Some(snapshot) = self.snapshot.get_untracked() else { return };
        let profiles = self.profiles.get_untracked();
        let mut events = self.events.get_untracked();
        if self.journal.try_update_value(|journal| journal.record(&mut events, &profiles, &snapshot.mappings, unix_millis())) == Some(true) {
            self.events.set(events);
        }

        // A connection that needs an answer comes first.
        let asking = profiles.iter().find(|profile| profile.managed.prompt.is_some()).map(|profile| profile.id);
        if asking != self.asking.get_value() {
            self.asking.set_value(asking);
            if let Some(profile) = asking {
                self.open(profile, Tab::Session);
            }
        }
        // New installs start with the form.
        let home = if profiles.is_empty() { Page::New } else { Page::Overview };
        match self.page.get_untracked() {
            None => self.page.set(Some(home)),
            Some(Page::Profile(id)) if !profiles.iter().any(|profile| profile.id == id) => self.page.set(Some(home)),
            Some(Page::New) => (),
            Some(Page::Map(Some(block))) if !super::address_map::blocks_of(&snapshot.mappings, &profiles).iter().any(|(known, _)| *known == block) => {
                self.page.set(Some(Page::Map(None)));
            }
            Some(_) if profiles.is_empty() => self.page.set(Some(home)),
            _ => (),
        }

        // The next member waits for whatever is in progress: a sign-in, a certificate review, another action.
        let waiting = self.task.busy.with_untracked(Option::is_some) || self.review.with_untracked(Option::is_some)
            || profiles.iter().any(|profile| matches!(profile.managed.state.as_str(), "starting" | "stopping"));
        if let Some(queue) = self.queue.get_untracked().filter(|_| !waiting) {
            let (next, rest) = next_member(&queue, &profiles);
            self.queue.set(rest);
            if let Some(next) = next {
                self.connect(next, None, None);
            }
        }
    }

    pub fn open(self, profile: Profile, tab: Tab) {
        self.tab.set(tab);
        self.page.set(Some(Page::Profile(profile)));
    }

    pub fn show_map(self, cidr: &str) {
        let range = super::cidr::parse(cidr);
        self.map_target.set(range.map(|range| range.to_string()));
        self.page.set(Some(Page::Map(range.map(|range| range.block().to_string()))));
    }

    /// Checks the plan the user saw (or, from the tray and groups, a fresh one) and the gateway certificate.
    pub fn connect(self, profile: Profile, preview: Option<Vec<Mapping>>, approval: Option<String>) {
        self.review.set(None);
        self.perform(profile.to_string(), async move {
            let attempt = async {
                let preview = match preview {
                    Some(preview) => preview,
                    None => {
                        self.refresh().await?;
                        self.planned(profile)
                    }
                };
                self.run(move |controller| connect(controller, profile, preview, approval)).await
            };
            match attempt.await {
                Ok(Some(review)) => {
                    self.review.set(Some((profile, review)));
                    self.open(profile, Tab::Session);
                }
                Ok(None) => self.read_sessions().await?,
                Err(error) => {
                    // Leaves the error on screen instead of going on with the group.
                    self.queue.set(None);
                    return Err(error);
                }
            }
            Ok(())
        });
    }

    pub async fn read_sessions(self) -> Result<()> {
        let sessions = self.run(|controller| Ok(sessions(controller))).await?;
        self.apply_sessions(sessions);
        Ok(())
    }

    /// The planned ranges of one connection, as last shown.
    pub fn planned(self, profile: Profile) -> Vec<Mapping> {
        self.snapshot.with_untracked(|snapshot| snapshot.iter().flat_map(|snapshot| &snapshot.mappings)
            .filter(|row| row.mapping.profile == profile).map(|row| row.mapping.clone()).collect())
    }

    pub fn disconnect(self, profile: Profile) {
        self.perform(profile.to_string(), async move {
            self.run(move |controller| disconnect(controller, profile)).await?;
            self.read_sessions().await
        });
    }

    pub fn load_learned(self, profile: Profile) {
        zgui::reactive::spawn_detached(async move {
            if let Ok(found) = self.run(move |controller| controller.learned(profile)).await {
                if self.learned.with_untracked(|known| known.get(&profile) != Some(&found)) {
                    self.learned.update(|known| { known.insert(profile, found); });
                }
            }
        });
    }

    /// pin, exclude, unpin, unexclude, or deleteSession for a choice of this session only.
    pub fn edit_range(self, profile: Profile, action: &'static str, cidr: String) {
        self.perform("range", async move {
            self.run(move |controller| match action {
                "deleteSession" => controller.route_via(profile, cidr.trim_end_matches("/32"), "undo"),
                _ => controller.edit_range(profile, action, &cidr),
            }).await?;
            self.refresh().await?;
            self.load_learned(profile);
            Ok(())
        });
    }

    pub fn release_alias(self, profile: Profile, original: String) {
        self.change("alias", move |controller| release_alias(controller, profile, original));
    }

    pub fn save_groups(self, groups: Vec<Group>) {
        self.change("groups", move |controller| save_groups(controller, groups));
    }

    pub fn save_bookmarks(self, bookmarks: Vec<Bookmark>) {
        self.perform("bookmarks", async move {
            let saved = bookmarks.clone();
            self.run(move |controller| save_bookmarks(controller, bookmarks)).await?;
            self.bookmarks.set(saved);
            Ok(())
        });
    }

    pub fn answer(self, confirm: Confirm) {
        match confirm {
            Confirm::Quit(_) => {
                let windows = use_windows();
                self.perform("quit", async move {
                    self.run(|controller| { finish_sessions(controller); Ok(()) }).await?;
                    windows.quit();
                    Ok(())
                });
            }
            Confirm::RemoveConnection(profile, _) => self.change("delete", move |controller| delete_connection(controller, profile)),
            Confirm::RemoveGroup(index, _) => {
                let mut groups = self.groups();
                if index < groups.len() {
                    groups.remove(index);
                    self.save_groups(groups);
                }
            }
        }
    }

    pub fn groups(self) -> Vec<Group> {
        self.snapshot.with_untracked(|snapshot| snapshot.as_ref().map(|snapshot| snapshot.groups.clone()).unwrap_or_default())
    }

    /// Tracked.
    pub fn name(self, profile: Profile) -> String {
        self.profiles.with(|profiles| profiles.iter().find(|known| known.id == profile).map(|known| known.name.clone()))
            .unwrap_or_else(|| profile.to_string())
    }

    pub fn traffic_of(self, profile: Profile) -> Option<TrafficView> {
        self.traffic.with(|traffic| traffic.iter().find(|flow| flow.profile == profile).cloned())
    }

    /// Reads session state on a thread of its own: cheap file reads, more often while a tunnel
    /// changes state or asks for input.
    pub fn poll(self) {
        let (controller, ui) = (self.controller(), ui());
        std::thread::spawn(move || {
            let (mut sessions_at, mut traffic_at, mut refresh_at) = (Instant::now(), Instant::now(), Instant::now());
            let (mut changing, mut connected, mut flowing) = (false, false, false);
            loop {
                std::thread::sleep(Duration::from_millis(100));
                if WAITING.load(Ordering::Relaxed) > 0 {
                    super::native::wake();
                }
                if sessions_at.elapsed() >= Duration::from_millis(if changing { 400 } else { 2000 }) {
                    sessions_at = Instant::now();
                    let found = sessions(&controller);
                    changing = found.iter().any(|session| matches!(session.state.as_str(), "starting" | "stopping"));
                    connected = found.iter().any(|session| session.state == "connected");
                    super::post(&ui, move || self.apply_sessions(found));
                }
                if traffic_at.elapsed() >= Duration::from_secs(1) && (connected || flowing) {
                    traffic_at = Instant::now();
                    flowing = connected;
                    let found = if connected { controller.traffic_views() } else { Vec::new() };
                    super::post(&ui, move || self.traffic.set(Arc::new(found)));
                }
                // While connected the plan follows learning and other VPNs.
                if !connected {
                    refresh_at = Instant::now();
                } else if refresh_at.elapsed() >= Duration::from_secs(15) {
                    if let Ok(snapshot) = controller.snapshot() {
                        super::post(&ui, move || self.apply_snapshot(snapshot));
                    }
                    refresh_at = Instant::now();
                }
            }
        });
    }
}

fn state_key(sessions: &[Session]) -> String {
    sessions.iter().map(|session| format!("{}{}{},", session.profile, session.state, session.mode.as_deref().unwrap_or_default())).collect()
}

/// The next member to connect, and the queue left after it. Members already up are skipped.
fn next_member(queue: &Queue, profiles: &[ProfileView]) -> (Option<Profile>, Option<Queue>) {
    let mut pending = queue.pending.iter().copied().filter(|id| {
        profiles.iter().any(|profile| profile.id == *id && !profile.external && !active(&profile.managed.state))
    });
    let next = pending.next();
    let rest: Vec<Profile> = pending.collect();
    (next, (!rest.is_empty()).then(|| Queue { group: queue.group.clone(), pending: rest }))
}

/// A connection for UI tests.
#[cfg(test)]
pub fn sample(slot: u16, state: &str) -> ProfileView {
    let id: Profile = format!("vpn{slot}").parse().unwrap();
    ProfileView {
        id, name: format!("VPN {slot}"), gateway: "vpn.example:443".into(), connection: None,
        managed: Session { profile: id, state: state.into(), detail: String::new(), mode: None, prompt: None, notice: None, reconnect: None },
        external: false, external_label: None, blocked: None,
        dns: DnsPlan { config: DnsSettings::default(), address: None, blocked: None },
        manual_dns: DnsSettings::default(), detected: None, unrouted: Vec::new(), saved_password: false,
        session_networks: Vec::new(), session_excluded: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_skips_members_that_are_up_or_gone() {
        let profiles = [sample(1, "connected"), sample(2, "failed"), sample(3, "idle")];
        let id = |slot: u16| -> Profile { format!("vpn{slot}").parse().unwrap() };
        let queue = Queue { group: "Work".into(), pending: vec![id(1), id(9), id(2), id(3)] };
        let (next, rest) = next_member(&queue, &profiles);
        assert_eq!(next, Some(id(2)));
        let rest = rest.unwrap();
        assert_eq!(rest.pending, [id(3)]);
        assert_eq!(next_member(&rest, &profiles), (Some(id(3)), None));
        assert_eq!(next_member(&Queue { group: "Work".into(), pending: vec![id(1)] }, &profiles), (None, None));
    }

    #[test]
    fn the_state_key_follows_states_and_modes_only() {
        let mut session = sample(1, "connected").managed;
        let before = state_key(std::slice::from_ref(&session));
        session.detail = "Routes active.".into();
        assert_eq!(state_key(std::slice::from_ref(&session)), before);
        session.mode = Some("off".into());
        assert_ne!(state_key(&[session]), before);
        assert_eq!(state_name("connected"), "Online");
    }
}
