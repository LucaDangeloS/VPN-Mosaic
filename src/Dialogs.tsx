import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState, type ReactNode } from "react";
import { languages, t, type Language } from "./i18n";
import type { Backends, ProfileId, TunnelMode } from "./types";

export type Theme = "system" | "light" | "dark";
export type DnsLevel = { profile: ProfileId; enabled: boolean };
export type Preferences = {
  defaultMode: TunnelMode; learning: boolean; language: "" | Language; dnsOrder: DnsLevel[];
  startWithWindows: boolean; startMinimized: boolean; closeToTray: boolean; recentDestinations: boolean;
};

const dark = window.matchMedia("(prefers-color-scheme: dark)");

export function storedTheme(): Theme {
  const value = localStorage.getItem("theme");
  return value === "light" || value === "dark" ? value : "system";
}

export function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme === "system" ? (dark.matches ? "dark" : "light") : theme;
}
dark.addEventListener("change", () => applyTheme(storedTheme()));
// Another window (Settings) changed the theme.
window.addEventListener("storage", (event) => event.key === "theme" && applyTheme(storedTheme()));

function Choice<T extends string>({ value, options, onChange }: { value: T; options: [T, string][]; onChange: (value: T) => void }) {
  return (
    <div className="choice" role="radiogroup">
      {options.map(([id, name]) => (
        <button key={id} type="button" role="radio" aria-checked={value === id} className={value === id ? "on" : ""}
          onClick={() => onChange(id)}>{name}</button>
      ))}
    </div>
  );
}

/** The Settings window: a separate native window, owned by the main one. */
export function SettingsWindow({ initial }: { initial: Preferences | null }) {
  const [theme, setTheme] = useState<Theme>(storedTheme);
  const [helper, setHelper] = useState(false);
  useEffect(() => {
    void invoke<Backends>("backends").then((found) => setHelper(found.helper)).catch(() => undefined);
  }, []);
  const [preferences, setPreferences] = useState<Preferences | null>(initial);
  const [error, setError] = useState("");
  const close = () => void invoke("close_settings");
  useEffect(() => {
    const key = (event: KeyboardEvent) => event.key === "Escape" && close();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);

  function pickTheme(next: Theme) {
    setTheme(next);
    localStorage.setItem("theme", next);
    applyTheme(next);
  }

  function save() {
    if (!preferences) return close();
    invoke("save_preferences", { preferences }).then(close).catch((reason) => setError(String(reason)));
  }

  return (
    <div className="window">
      <label className="field"><span className="field-label">{t("Language")}</span>
        {preferences && (
          <select value={preferences.language} onChange={(event) =>
            setPreferences({ ...preferences, language: event.currentTarget.value as Preferences["language"] })}>
            <option value="">{t("System")}</option>
            {languages.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
          </select>
        )}
      </label>
      <label className="field"><span className="field-label">{t("Appearance")}</span>
        <Choice value={theme} onChange={pickTheme} options={[["system", t("System")], ["light", t("Light")], ["dark", t("Dark")]]} />
      </label>
      {preferences && (
        <>
          <label className="field"><span className="field-label">{t("Tunnel on connect")}</span>
            <Choice value={preferences.defaultMode} onChange={(defaultMode) => setPreferences({ ...preferences, defaultMode })}
              options={[["split", t("Split")], ["full", t("Full")], ["learn", t("Learn")]]} />
          </label>
          <label className="check">
            <input type="checkbox" checked={preferences.learning}
              onChange={(event) => setPreferences({ ...preferences, learning: event.currentTarget.checked })} />
            {t("Learn routes automatically")}
          </label>
          <label className="check">
            <input type="checkbox" checked={preferences.recentDestinations}
              onChange={(event) => setPreferences({ ...preferences, recentDestinations: event.currentTarget.checked })} />
            {t("Show recent destinations (in memory, five minutes)")}
          </label>
          <fieldset className="field options">
            <legend className="field-label">{t("Windows")}</legend>
            <label className="check">
              <input type="checkbox" checked={preferences.startWithWindows}
                onChange={(event) => setPreferences({ ...preferences, startWithWindows: event.currentTarget.checked })} />
              {t("Start with Windows")}
            </label>
            <label className="check">
              <input type="checkbox" checked={preferences.startMinimized} disabled={!preferences.startWithWindows}
                onChange={(event) => setPreferences({ ...preferences, startMinimized: event.currentTarget.checked })} />
              {t("Start minimized in the notification area")}
            </label>
            <p className="quiet">{t("Closing the window keeps VPNMosaic in the notification area. Quit from its menu.")}</p>
            <p className="quiet">{helper
              ? t("Helper service: running. Connections start without a Windows approval prompt.")
              : t("Helper service: not installed. Each connection asks Windows for approval; install VPNMosaic for all users to add it.")}</p>
          </fieldset>
        </>
      )}
      {error && <p className="alert">{error}</p>}
      <div className="row end-row">
        <button className="ghost" onClick={close}>{t("Cancel")}</button>
        <button className="action small" onClick={save}>{t("Save")}</button>
      </div>
    </div>
  );
}

/** System DNS first, then the enabled VPNs in order, for names no VPN domain covers (Split only). */
export function DnsOrder({ levels, names, disabled, onChange }: {
  levels: DnsLevel[]; names: [ProfileId, string][]; disabled?: boolean; onChange: (levels: DnsLevel[]) => void;
}) {
  const shown = levels.filter((level) => names.some(([id]) => id === level.profile));
  function move(index: number, step: number) {
    const next = [...shown];
    [next[index], next[index + step]] = [next[index + step], next[index]];
    onChange([...next, ...levels.filter((level) => !next.includes(level))]);
  }
  return (
    <div className="field"><span className="field-label">{t("DNS for other names")}</span>
      <ol className="dns-order">
        <li><span className="dns-rank">1</span><span className="dns-name">{t("System DNS")}</span></li>
        {shown.map((level, index) => (
          <li key={level.profile} className={level.enabled ? "" : "off"}>
            <span className="dns-rank">{index + 2}</span>
            <label className="dns-name">
              <input type="checkbox" checked={level.enabled} disabled={disabled} onChange={(event) => onChange(levels.map((item) =>
                item.profile === level.profile ? { ...item, enabled: event.currentTarget.checked } : item))} />
              {names.find(([id]) => id === level.profile)?.[1]}
            </label>
            <button type="button" className="ghost tiny" aria-label={t("Move up")} disabled={disabled || index === 0}
              onClick={() => move(index, -1)}>↑</button>
            <button type="button" className="ghost tiny" aria-label={t("Move down")} disabled={disabled || index === shown.length - 1}
              onClick={() => move(index, 1)}>↓</button>
          </li>
        ))}
      </ol>
      <span className="quiet">{t("Asked in order until one answers. Off while a VPN is in Full.")}</span>
    </div>
  );
}

function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const key = (event: KeyboardEvent) => event.key === "Escape" && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);
  return (
    <div className="dialog-backdrop" onMouseDown={(event) => event.target === event.currentTarget && onClose()}>
      <section className="dialog" role="dialog" aria-modal="true" aria-label={title}>
        <h2>{title}</h2>
        {children}
      </section>
    </div>
  );
}

export function AboutDialog({ onClose }: { onClose: () => void }) {
  const [about, setAbout] = useState<{ version: string } | null>(null);
  useEffect(() => { void invoke<{ version: string }>("about").then(setAbout).catch(() => undefined); }, []);
  return (
    <Dialog title="VPNMosaic" onClose={onClose}>
      <dl className="facts">
        <dt>{t("Version")}</dt><dd>{about?.version ?? "…"}</dd>
      </dl>
      <div className="row end-row"><button className="action small" onClick={onClose}>{t("Close")}</button></div>
    </Dialog>
  );
}
