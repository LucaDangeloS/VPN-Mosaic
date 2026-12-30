//! The user interface: native windows drawn by zgui (https://github.com/zortax/zgui). It is a
//! child of the controller's module and calls it directly; there is no message layer.
//!
//! `state.rs` holds what the windows show. Each page is a file of its own.

mod address_map;
mod cidr;
mod connection_form;
mod destinations;
mod dialogs;
mod events;
mod groups;
mod i18n;
mod icons;
mod overview;
mod profile;
mod spanish;
mod state;
mod traffic;
mod tray;
mod widgets;

use super::*;
use i18n::{count, t, tr};
use icons::*;
use dialogs::{AboutDialogProps, ConfirmDialogProps};
use state::{Page, Store, Tab};
use widgets::*;
use zgui::{
    prelude::*,
    reactive::{LocalStorage, StoredValue, Ui},
    vocab::Role,
};
use zgui_ui_tokens::prelude::{ColorScheme, ThemeProviderProps};

const SHEET: &str = include_str!("style.css");
const LIGHT: &str = include_str!("light.css");
const DARK: &str = include_str!("dark.css");

/// The windows, and the only place that opens, shows or hides them.
#[derive(Clone, Copy)]
pub struct Shell {
    store: Store,
    windows: StoredValue<Windows, LocalStorage>,
    main: StoredValue<Option<WindowHandle>, LocalStorage>,
    dashboard: StoredValue<Option<WindowHandle>, LocalStorage>,
    settings: StoredValue<Option<WindowHandle>, LocalStorage>,
    tray: StoredValue<Option<tray_icon::TrayIcon>, LocalStorage>,
    dashboard_shown: StoredValue<bool>,
    dashboard_hidden_at: StoredValue<Option<Instant>>,
}

impl Shell {
    fn new(store: Store) -> Self {
        Self {
            store,
            windows: StoredValue::new_local(use_windows()),
            main: StoredValue::new_local(None),
            dashboard: StoredValue::new_local(None),
            settings: StoredValue::new_local(None),
            tray: StoredValue::new_local(None),
            dashboard_shown: StoredValue::new(false),
            dashboard_hidden_at: StoredValue::new(None),
        }
    }

    /// Both stay hidden until asked for: they are there from the start so they open at once.
    fn open(self) {
        let main = self.windows.with_value(|windows| windows.open(
            WindowOptions::new(PRODUCT).with_size(1120.0, 760.0).with_min_size(740.0, 580.0).with_visible(false).on_close_request(move || {
                // Sessions, prompts and the tray keep running; Quit is in the tray menu.
                self.hide_main();
                CloseResponse::Veto
            }),
            || view! { Root(page = Window::Main) },
        ));
        self.main.set_value(Some(main));
        let dashboard = self.windows.with_value(|windows| windows.open(
            WindowOptions::new(dashboard_title()).with_size(tray::WIDTH, tray::HEIGHT).with_visible(false).with_resizable(false)
                .with_decorations(Decorations::None).with_level(WindowLevel::AlwaysOnTop)
                .on_close_request(move || { self.hide_dashboard(); CloseResponse::Veto }),
            || view! { Root(page = Window::Dashboard) },
        ));
        keep(dashboard.on_focus_change(move |focused| if !focused && self.dashboard_shown.get_value() { self.hide_dashboard() }));
        self.dashboard.set_value(Some(dashboard));
    }

    pub fn show_main(self) {
        native::decorate(PRODUCT);
        self.main.with_value(|main| if let Some(main) = main {
            main.set_visible(true);
            main.focus();
        });
        native::restore(PRODUCT);
    }

    fn hide_main(self) {
        self.close_settings();
        self.main.with_value(|main| if let Some(main) = main { main.set_visible(false) });
    }

    pub fn hide_dashboard(self) {
        self.dashboard_shown.set_value(false);
        self.dashboard_hidden_at.set_value(Some(Instant::now()));
        self.dashboard.with_value(|window| if let Some(window) = window { window.set_visible(false) });
    }

    /// A click on the notification area icon, at a point of the desktop in physical pixels.
    pub fn toggle_dashboard(self, x: i32, y: i32) {
        if self.dashboard_shown.get_value() {
            return self.hide_dashboard();
        }
        // The click that took focus away already hid it: this click must not reopen it.
        if self.dashboard_hidden_at.get_value().is_some_and(|at| at.elapsed() < Duration::from_millis(300)) {
            return;
        }
        native::place_popup(&dashboard_title(), x, y);
        self.dashboard_shown.set_value(true);
        self.dashboard.with_value(|window| if let Some(window) = window {
            window.set_visible(true);
            window.focus();
        });
    }

    pub fn open_settings(self) {
        self.show_main();
        if self.settings.with_value(|window| window.as_ref().filter(|window| window.is_open()).map(WindowHandle::focus)).is_some() {
            return;
        }
        let title = format!("{} — {PRODUCT}", t("Settings"));
        let options = WindowOptions::new(title.clone()).with_size(440.0, 520.0).with_resizable(false);
        let options = self.main.with_value(|main| match main {
            Some(main) => options.with_parent(main),
            None => options,
        });
        let window = self.windows.with_value(|windows| windows.open(options, || view! { Root(page = Window::Settings) }));
        self.settings.set_value(Some(window));
        self.apply_theme(&self.store.preferences.with_untracked(|preferences| preferences.theme.clone()));
        ui().post(move || native::decorate(&title));
    }

    pub fn close_settings(self) {
        if let Some(window) = self.settings.try_update_value(Option::take).flatten().filter(WindowHandle::is_open) {
            window.close();
        }
    }

    /// The title bars; the pages follow the preference by themselves.
    pub fn apply_theme(self, theme: &str) {
        let dark = theme == "dark" || (theme != "light" && self.store.system_dark.get_untracked());
        let scheme = Some(if dark { zgui::platform::ColorScheme::Dark } else { zgui::platform::ColorScheme::Light });
        for window in [self.main, self.settings] {
            window.with_value(|window| if let Some(window) = window { window.set_theme(scheme) });
        }
    }

    /// Follows the light or dark mode of Windows. zgui creates its windows with the mode of that
    /// moment as a fixed choice, so they never hear of a change (`prefers_dark` stays as it was).
    fn follow_system(self) {
        let ui = ui();
        std::thread::spawn(move || native::watch_dark(|dark| {
            post(&ui, move || {
                self.store.system_dark.set(dark);
                self.store.preferences.with_untracked(|preferences| self.apply_theme(&preferences.theme));
            });
            true
        }));
    }

    /// Builds the windows again in the saved language.
    pub fn apply_language(self, store: Store) {
        store.preferences.with_untracked(|preferences| choose_language(&preferences.language));
        store.epoch.update(|epoch| *epoch += 1);
        self.update_tray(&store.controller().tray_view());
    }

    fn update_tray(self, view: &TrayView) {
        self.tray.with_value(|tray| if let Some(tray) = tray { tray::update(tray, view) });
    }
}

/// Runs work on the UI thread, from any thread. Always use this instead of `Ui::post`: zgui delivers
/// posted work with a repaint, and Windows does not repaint a hidden or minimized window, so an
/// app in the notification area would never see it.
fn post(ui: &Ui, work: impl FnOnce() + Send + 'static) {
    ui.post(work);
    native::wake();
}

fn dashboard_title() -> String {
    format!("{PRODUCT} — notification area")
}

fn choose_language(saved: &str) {
    i18n::set_language(saved, installer_language().as_deref(), &native::system_language());
}

/// Keeps a guard for as long as the app runs.
fn keep(guard: impl std::any::Any) {
    thread_local! { static KEPT: std::cell::RefCell<Vec<Box<dyn std::any::Any>>> = const { std::cell::RefCell::new(Vec::new()) } }
    KEPT.with_borrow_mut(|kept| kept.push(Box::new(guard)));
}

pub fn run() {
    // One app per installation: a second launch (Start menu, autostart) shows the running one,
    // which may be hidden in the notification area, and exits.
    let root = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join(IDENTIFIER);
    #[cfg(windows)]
    if !crate::winnative::first_instance(&format!("vpnrelay-{IDENTIFIER}")) {
        let _ = fs::write(root.join("show-request"), "");
        return;
    }
    if let Err(error) = fs::create_dir_all(&root) {
        return native::tell(&format!("{}: {error}", root.display()));
    }
    let _ = fs::remove_file(root.join("show-request"));
    let controller = Arc::new(Controller::new(root));
    // Connections saved before 0.4 get their stable key (the saved-password identity).
    if let Ok(mut settings) = controller.settings() {
        let mut changed = false;
        for connection in settings.connections.iter_mut().filter(|connection| connection.key.is_empty()) {
            connection.key = new_key(connection.id);
            changed = true;
        }
        if changed {
            let _ = controller.save(&settings);
        }
    }
    let preferences = controller.settings().map(|settings| settings.preferences).unwrap_or_default();
    choose_language(&preferences.language);
    if preferences.start_with_windows {
        // The executable may have moved (reinstall to another folder).
        let _ = apply_startup(true);
    }
    // Started with Windows and set to start minimized: stay in the notification area.
    let hidden = preferences.start_minimized && std::env::args().any(|argument| argument == "--autostart");
    // zgui draws with DirectX 12 on Windows, whose shader compiler takes 4 to 6 s at every start.
    // Vulkan takes half a second; the others stay as fallbacks.
    if std::env::var_os("ZGUI_BACKENDS").is_none() {
        std::env::set_var("ZGUI_BACKENDS", "vulkan,dx12,gl");
    }
    let result = app().without_primary_window().with_exit_policy(ExitPolicy::Explicit).with_application_id(IDENTIFIER).with_stylesheet(SHEET)
        .with_context(move || start(controller, hidden)).run(|| ());
    if let Err(error) = result {
        native::tell(&error.to_string());
    }
}

/// Runs once, above every window.
fn start(controller: Arc<Controller>, hidden: bool) {
    let store = Store::new(Arc::clone(&controller));
    let shell = Shell::new(store);
    provide_context(store);
    provide_context(shell);
    shell.open();
    shell.follow_system();
    shell.tray.set_value(tray::create(store, shell));
    shell.update_tray(&controller.tray_view());

    let (posting, view_of) = (ui(), Arc::clone(&controller));
    let _ = controller.listener.set(Box::new(move |notice| match notice {
        Notice::ShowMain => post(&posting, move || shell.show_main()),
        Notice::Tray => {
            let view = view_of.tray_view();
            post(&posting, move || shell.update_tray(&view));
        }
    }));
    let watcher = Arc::clone(&controller);
    std::thread::spawn(move || watcher.watch_detection());
    store.perform("refresh", store.refresh());
    // Its window exists by then, and a window that was never shown needs no waking.
    ui().post(|| native::remember(PRODUCT));
    store.poll();
    // Without the icon there would be no way back to a hidden window.
    if !hidden || shell.tray.with_value(Option::is_none) {
        ui().post(move || shell.show_main());
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Window {
    Main,
    Dashboard,
    Settings,
}

/// What every window needs around its page: the palette, and a rebuild when the language changes.
#[component]
fn Root(page: Window) -> impl IntoView {
    let store = expect_context::<Store>();
    let dark = Memo::new(move |_| store.preferences.with(|preferences| match preferences.theme.as_str() {
        "dark" => true,
        "light" => false,
        _ => store.system_dark.get(),
    }));
    effect(move |_: Option<()>| install_stylesheet("vpnmosaic-palette", if dark.get() { DARK } else { LIGHT }));
    view! {
        ThemeProvider(scheme = sig(move || if dark.get() { ColorScheme::Dark } else { ColorScheme::Light })) {
            {move || {
                store.epoch.track();
                match page {
                    Window::Main => view! { MainWindow() }.into_any(),
                    Window::Dashboard => view! { tray::Dashboard() }.into_any(),
                    Window::Settings => view! { dialogs::SettingsWindow() }.into_any(),
                }
            }}
        }
    }
}

fn brand(size: u8) -> AnyView {
    view! { row(class = "brand") {{tray::mark(size)} row { text {"VPN"} text(class = "brand-accent") {"Mosaic"} }} }.into_any()
}

#[component]
fn MainWindow() -> impl IntoView {
    let store = expect_context::<Store>();
    let page = Memo::new(move |_| store.page.get());
    let error = Memo::new(move |_| {
        let error = store.task.error.get();
        if !error.is_empty() { return error }
        store.snapshot.with(|snapshot| snapshot.as_ref().and_then(|snapshot| snapshot.inventory_error.as_deref()).map(tr)).unwrap_or_default()
    });
    let top = NodeRef::new();
    effect(move |_: Option<()>| {
        page.track();
        store.tab.track();
        error.track();
        top.scroll_to(ScrollTarget::IntoViewStart, ScrollBehavior::Instant);
    });
    view! {
        row(class = "app") {
            Rail(page = page)
            scroll(class = "main", a11y:role = Role::Main) {
                column(class = "content") {
                    box(class = "top", node_ref = top) {}
                    {move || error.with(|error| (!error.is_empty()).then(|| alert(error.clone())))}
                    {move || match page.get() {
                        None => ().into_any(),
                        Some(Page::Overview) => view! { overview::OverviewPage() }.into_any(),
                        Some(Page::Groups) => view! { groups::GroupsPage() }.into_any(),
                        Some(Page::Destinations) => view! { destinations::DestinationsPage() }.into_any(),
                        Some(Page::Map(block)) => map_page(block),
                        Some(Page::Dns) => view! { dialogs::DnsPage() }.into_any(),
                        Some(Page::Events) => view! { events::EventsPage() }.into_any(),
                        Some(Page::New) => view! { NewPage() }.into_any(),
                        Some(Page::Profile(id)) => view! { profile::ProfilePage(id = id) }.into_any(),
                    }}
                }
            }
        }
        ConfirmDialog()
        AboutDialog()
    }
}

fn map_page(block: Option<String>) -> AnyView {
    let title = block.clone().unwrap_or_else(|| t("All ranges"));
    let class = if block.is_some() { "h1 mono" } else { "h1" };
    let map = match block {
        Some(block) => view! { address_map::AddressMap(only = block) }.into_any(),
        None => view! { address_map::AddressMap() }.into_any(),
    };
    view! {
        row(class = "page-head") { column(class = "page-title") { text(class = "eyebrow") {{t("Address map")}} box(class = class) {{title}} } }
        {map}
    }.into_any()
}

#[component]
fn NewPage() -> impl IntoView {
    let store = expect_context::<Store>();
    let can_add = Memo::new(move |_| store.snapshot.with(|snapshot| snapshot.as_ref().is_none_or(|snapshot| snapshot.can_add)));
    let some = store.profiles.with_untracked(|profiles| !profiles.is_empty());
    let back = zgui::reactive::UnsyncCallback::new(move |()| store.page.set(Some(Page::Overview)));
    let save = zgui::reactive::UnsyncCallback::new(move |form: ConnectionForm| store.perform("save", async move {
        store.run(move |controller| save_connection(controller, None, form)).await?;
        store.refresh().await?;
        store.page.set(Some(Page::Overview));
        Ok(())
    }));
    let busy = sig(move || store.task.is_busy());
    let form = connection_form::new_form(store.backends.with_untracked(|backends| backends.preferred));
    view! {
        row(class = "page-head") { column(class = "page-title") { text(class = "eyebrow") {{t("New connection")}} box(class = "h1") {{t("Add a VPN")}} } }
        {move || if !can_add.get() {
            view! {
                column(class = "stack") {
                    {note(tr("No connection slot is free. Remove a connection to add another."))}
                    row(class = "row") { Btn(class = "ghost", on:click = move |_| back.run(())) {{t("Back")}} }
                }
            }.into_any()
        } else if some {
            view! { connection_form::FormPanel(initial = form.clone(), busy = busy, locked = fixed(false), on_save = save, on_cancel = back) }.into_any()
        } else {
            view! { connection_form::FormPanel(initial = form.clone(), busy = busy, locked = fixed(false), on_save = save) }.into_any()
        }}
    }
}

#[component]
fn Rail(page: Memo<Option<Page>>) -> impl IntoView {
    let store = expect_context::<Store>();
    let shell = expect_context::<Shell>();
    let any = Memo::new(move |_| store.profiles.with(|profiles| !profiles.is_empty()));
    let loaded = Memo::new(move |_| store.snapshot.with(Option::is_some));
    let pages = move || [
        (Page::Overview, LAYOUT_DASHBOARD, "Overview"), (Page::Groups, LAYERS, "Groups"), (Page::Destinations, RADAR, "Destinations"),
        (Page::Map(None), MAP, "All ranges"), (Page::Dns, GLOBE, "DNS"), (Page::Events, ACTIVITY, "Events"),
    ].map(|(target, outline, name)| {
        let shown = target.clone();
        view! {
            Btn(class = "nav", class:on = move || page.with(|page| page.as_ref() == Some(&shown)), on:click = move |_| {
                store.map_target.set(None);
                store.page.set(Some(target.clone()));
            }) {{icon(outline, 17)} text {{t(name)}}}
        }.into_any()
    }).into_iter().collect::<Vec<_>>();
    let channels = move || store.profiles.get().iter().map(|profile| channel(store, page, profile)).collect::<Vec<_>>();
    let blocks = Memo::new(move |_| store.snapshot.with(|snapshot| snapshot.as_ref()
        .map(|snapshot| address_map::blocks_of(&snapshot.mappings, &snapshot.profiles)).unwrap_or_default()));
    let ranges = move || {
        let blocks = blocks.get();
        let heading = (!blocks.is_empty()).then(|| view! { text(class = "rail-label") {{t("Address map")}} }.into_any());
        heading.into_iter().chain(blocks.into_iter().map(|(cidr, n)| {
            let target = Page::Map(Some(cidr.clone()));
            let shown = target.clone();
            view! {
                Btn(class = "channel", class:on = move || page.with(|page| page.as_ref() == Some(&shown)), on:click = move |_| {
                    store.map_target.set(None);
                    store.page.set(Some(target.clone()));
                }) {
                    box(class = "channel-mark") {{icon(WAYPOINTS, 15)}}
                    column(class = "channel-main") {
                        text(class = "channel-name mono") {{cidr.clone()}}
                        text(class = "channel-state") {{count(n, "{n} range", "{n} ranges")}}
                    }
                }
            }.into_any()
        })).collect::<Vec<_>>()
    };
    let leftovers = Memo::new(move |_| store.snapshot.with(|snapshot| snapshot.as_ref().map(|snapshot| snapshot.leftovers.clone()).unwrap_or_default()));
    let doing = move |name: &'static str| store.task.busy.with(|busy| busy.as_deref() == Some(name));
    let busy = sig(move || store.task.is_busy());
    view! {
        column(class = "rail", a11y:role = Role::Navigation, a11y:label = t("Connections")) {
            {brand(22)}
            scroll(class = "rail-body") { column(class = "rail-list") {
                if move || any.get() { column(class = "navigation") {{pages}} }
                row(class = "rail-head") {
                    text(class = "rail-label") {{t("Connections")}}
                    if move || loaded.get() { Btn(class = "ghost tiny", label = t("Add a VPN"), on:click = move |_| store.page.set(Some(Page::New))) {{t("+ Add")}} }
                }
                {channels}
                {ranges}
                if move || !leftovers.with(Vec::is_empty) {
                    column(class = "leftovers") {
                        text(class = "strong") {{t("Leftovers")}}
                        {move || leftovers.get().into_iter().map(|item| view! { text(class = "leftover") {{item}} }.into_any()).collect::<Vec<_>>()}
                        Btn(class = "ghost", disabled = busy, on:click = move |_| store.change("leftovers", |controller| controller.clean_leftovers())) {
                            {move || t(if doing("leftovers") { "Removing…" } else { "Remove" })}
                        }
                    }
                }
            } }
            column(class = "navigation rail-foot") {
                    Btn(class = "nav", disabled = busy, on:click = move |_| store.perform("refresh", store.refresh())) {
                        {icon(REFRESH_CW, 16)} text {{move || t(if doing("refresh") { "Reading routes…" } else { "Re-read routes" })}}
                    }
                    Btn(class = "nav", on:click = move |_| shell.open_settings()) {{icon(SETTINGS_2, 17)} text {{t("Settings")}}}
                    Btn(class = "nav", on:click = move |_| store.about.set(true)) {{icon(INFO, 17)} text {{t("About")}}}
            }
        }
    }
}

fn channel(store: Store, page: Memo<Option<Page>>, profile: &ProfileView) -> AnyView {
    let id = profile.id;
    let name = profile.name.clone();
    let light = led(profile);
    let kind = kind_short(profile.connection.as_ref().map_or(VpnKind::Fortinet, |form| form.kind));
    let status = status_text(profile);
    let flowing = profile.managed.state == "connected" && profile.managed.prompt.is_none();
    let state = move || match store.traffic_of(id).and_then(|flow| flow.down).filter(|_| flowing) {
        Some(down) => format!("{status} · ↓{}", rate(Some(down))),
        None => status.clone(),
    };
    view! {
        Btn(class = "channel", class:on = move || page.with(|page| *page == Some(Page::Profile(id))), on:click = move |_| store.open(id, Tab::Session)) {
            box(class = "channel-mark") {{light}}
            column(class = "channel-main") {
                row(class = "channel-title") {
                    {chip(id)} text(class = "channel-name clip") {{name}} text(class = "kind-tag") {{kind}}
                }
                text(class = "channel-state") {{state}}
            }
        }
    }.into_any()
}

/// What Windows does for the windows and zgui has no call for.
#[cfg(windows)]
mod native {
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, POINT, RECT},
        Globalization::GetUserDefaultLocaleName,
        Graphics::Gdi::{GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST},
        System::{LibraryLoader::GetModuleHandleW, Threading::GetCurrentThreadId},
        UI::{
            HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI},
            WindowsAndMessaging::{
                EnumThreadWindows, GetWindowLongPtrW, GetWindowTextW, IsIconic, IsWindowVisible, LoadImageW, MessageBoxW, PostMessageW, SendMessageW, SetWindowLongPtrW, SetWindowPos,
                ShowWindow, GWL_EXSTYLE, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_SHARED, MB_ICONERROR, SWP_NOACTIVATE, SWP_NOZORDER, SW_RESTORE, WM_PAINT, WM_SETICON,
                WS_EX_APPWINDOW, WS_EX_TOOLWINDOW,
            },
        },
    };

    static MAIN: AtomicIsize = AtomicIsize::new(0);

    /// The window `wake` paints.
    pub fn remember(title: &str) {
        MAIN.store(window(title).map_or(0, |window| window as isize), Ordering::Relaxed);
    }

    /// Makes a hidden or minimized main window run its queue.
    pub fn wake() {
        let main = MAIN.load(Ordering::Relaxed) as HWND;
        // SAFETY: calls with a window of this process; a stale handle only fails.
        unsafe {
            if !main.is_null() && (IsWindowVisible(main) == 0 || IsIconic(main) != 0) {
                PostMessageW(main, WM_PAINT, 0, 0);
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    /// One of this thread's windows, by its title.
    fn window(title: &str) -> Option<HWND> {
        struct Search {
            title: Vec<u16>,
            found: Option<HWND>,
        }
        unsafe extern "system" fn check(window: HWND, search: LPARAM) -> i32 {
            // SAFETY: the pointer is the `Search` below, alive for the whole call.
            let search = unsafe { &mut *(search as *mut Search) };
            let mut text = [0u16; 128];
            // SAFETY: the buffer and its length match.
            let length = unsafe { GetWindowTextW(window, text.as_mut_ptr(), text.len() as i32) } as usize;
            if text[..=length.min(text.len() - 1)] == search.title[..] {
                search.found = Some(window);
                return 0;
            }
            1
        }
        let mut search = Search { title: wide(title), found: None };
        // SAFETY: `check` only uses the search during this call.
        unsafe { EnumThreadWindows(GetCurrentThreadId(), Some(check), &raw mut search as LPARAM) };
        search.found
    }

    /// The app's icon, for the title bar and the taskbar.
    pub fn decorate(title: &str) {
        let Some(window) = window(title) else { return };
        for (kind, size) in [(ICON_SMALL, 16), (ICON_BIG, 32)] {
            // SAFETY: resource 1 is the icon build.rs embeds; shared icons are never destroyed.
            unsafe {
                let icon = LoadImageW(GetModuleHandleW(std::ptr::null()), 1 as *const u16, IMAGE_ICON, size, size, LR_SHARED);
                if !icon.is_null() {
                    SendMessageW(window, WM_SETICON, kind as usize, icon as isize);
                }
            }
        }
    }

    /// Brings a minimized window back.
    pub fn restore(title: &str) {
        // SAFETY: a window of this thread.
        if let Some(window) = window(title) { unsafe { if IsIconic(window) != 0 { ShowWindow(window, SW_RESTORE); } } }
    }

    /// Where a popup of `size` goes for a click at `click`: above it, inside the work area
    /// (left, top, right, bottom); below it when the taskbar is at the top.
    pub fn popup_place(click: (i32, i32), size: (i32, i32), area: (i32, i32, i32, i32), scale: f64) -> (i32, i32) {
        let (left, top, right, bottom) = area;
        let margin = (12.0 * scale) as i32;
        let x = (click.0 - size.0 / 2).min(right - size.0 - 8).max(left + 8);
        let above = click.1 - size.1 - margin;
        let y = if above < top { click.1 + margin } else { above };
        (x, y.min(bottom - size.1 - 8).max(top + 8))
    }

    /// Puts the dashboard by the notification area, without a taskbar button.
    pub fn place_popup(title: &str, x: i32, y: i32) {
        let Some(window) = window(title) else { return };
        // SAFETY: a window of this thread; every pointer is to a local.
        unsafe {
            let monitor = MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST);
            let mut info = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..std::mem::zeroed() };
            let (mut dpi, mut same) = (96, 96);
            if GetMonitorInfoW(monitor, &mut info) == 0 || GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi, &mut same) != 0 {
                return;
            }
            let RECT { left, top, right, bottom } = info.rcWork;
            let scale = f64::from(dpi) / 96.0;
            let fit = |wanted: f32, room: i32| ((f64::from(wanted) * scale) as i32).min(room - 16);
            let size = (fit(super::tray::WIDTH, right - left), fit(super::tray::HEIGHT, bottom - top));
            let (x, y) = popup_place((x, y), size, (left, top, right, bottom), scale);
            let style = GetWindowLongPtrW(window, GWL_EXSTYLE);
            SetWindowLongPtrW(window, GWL_EXSTYLE, (style | WS_EX_TOOLWINDOW as isize) & !(WS_EX_APPWINDOW as isize));
            SetWindowPos(window, std::ptr::null_mut(), x, y, size.0, size.1, SWP_NOACTIVATE | SWP_NOZORDER);
        }
    }

    pub fn system_dark() -> bool {
        crate::winnative::appearance::dark(crate::winnative::appearance::KEY)
    }

    pub fn watch_dark(changed: impl FnMut(bool) -> bool) {
        crate::winnative::appearance::watch(crate::winnative::appearance::KEY, changed);
    }

    /// "es-ES"
    pub fn system_language() -> String {
        let mut name = [0u16; 85];
        // SAFETY: the buffer and its length match.
        let length = unsafe { GetUserDefaultLocaleName(name.as_mut_ptr(), name.len() as i32) };
        String::from_utf16_lossy(&name[..(length.max(1) - 1) as usize])
    }

    /// Without a console, a failed start would be silent.
    pub fn tell(message: &str) {
        let (text, title) = (wide(message), wide(super::PRODUCT));
        // SAFETY: both strings end in a zero and outlive the call.
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_ICONERROR) };
    }
}

#[cfg(not(windows))]
mod native {
    pub fn decorate(_title: &str) {}
    pub fn remember(_title: &str) {}
    pub fn wake() {}
    pub fn restore(_title: &str) {}
    pub fn place_popup(_title: &str, _x: i32, _y: i32) {}
    pub fn system_dark() -> bool {
        false
    }
    pub fn watch_dark(_changed: impl FnMut(bool) -> bool) {}
    pub fn system_language() -> String {
        std::env::var("LANG").unwrap_or_default()
    }
    pub fn tell(message: &str) {
        eprintln!("{message}");
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::native::popup_place;

    #[test]
    fn the_dashboard_stays_inside_the_work_area() {
        let area = (0, 0, 1920, 1152);
        assert_eq!(popup_place((1700, 1170), (408, 560), area, 1.0), (1496, 584));
        assert_eq!(popup_place((1900, 1170), (408, 560), area, 1.0).0, 1504);
        // Taskbar at the top.
        assert_eq!(popup_place((1700, 20), (408, 560), (0, 48, 1920, 1200), 1.0).1, 56);
        // A screen to the left of the main one.
        assert_eq!(popup_place((-1900, 1170), (408, 560), (-1920, 0, 0, 1152), 1.0).0, -1912);
    }
}
