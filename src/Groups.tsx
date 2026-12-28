import { useState, type FormEvent } from "react";
import { Layers, Pencil, Plus, Trash2 } from "lucide-react";
import { count, t } from "./i18n";
import { stateNames, toneOf, type Group, type Profile, type ProfileId } from "./types";

type Props = {
  groups: Group[]; profiles: Profile[]; busy: boolean;
  /** The group being connected, and how many members are still waiting. */
  queue: { group: string; waiting: number } | null;
  save: (groups: Group[]) => Promise<void>;
  connect: (group: Group) => void; disconnect: (group: Group) => void; cancel: () => void;
  open: (id: ProfileId) => void;
};

const live = (profile: Profile) => profile.external || ["starting", "connected", "stopping"].includes(profile.managed.state);

export function Groups({ groups, profiles, busy, queue, save, connect, disconnect, cancel, open }: Props) {
  /** Index of the group being edited; groups.length for a new one. */
  const [editing, setEditing] = useState<number | null>(null);
  const store = (index: number, group: Group | null) => void save(group
    ? index < groups.length ? groups.map((old, i) => i === index ? group : old) : [...groups, group]
    : groups.filter((_, i) => i !== index)).then(() => setEditing(null));
  return (
    <>
      <header className="page-head">
        <div>
          <h1>{t("Groups")}</h1>
          <p className="quiet">{t("Connects several VPNs one after another. Each one still asks for its code or browser sign-in.")}</p>
        </div>
        <button className="action" disabled={busy || editing !== null} onClick={() => setEditing(groups.length)}><Plus size={16} />{t("New group")}</button>
      </header>
      <div className="stack">
        {!groups.length && editing === null && <p className="quiet">{t("No groups yet.")}</p>}
        {groups.map((group, index) => {
          if (editing === index) {
            return <Editor key={index} initial={group} profiles={profiles} busy={busy} onSave={(next) => store(index, next)} onCancel={() => setEditing(null)} />;
          }
          const members = group.members.flatMap((id) => profiles.find((profile) => profile.id === id) ?? []);
          const running = queue?.group === group.name;
          return (
            <section className="panel group" key={index} aria-label={group.name}>
              <div className="traffic-head">
                <h2><Layers size={17} />{group.name}</h2>
                <button className="ghost" title={t("Edit group")} aria-label={t("Edit group")} disabled={busy || editing !== null || running}
                  onClick={() => setEditing(index)}><Pencil size={14} /></button>
                <button className="ghost danger" title={t("Delete group")} aria-label={t("Delete group")} disabled={busy || editing !== null || running}
                  onClick={() => window.confirm(t("Delete the group {name}? Its connections stay.", { name: group.name })) && store(index, null)}>
                  <Trash2 size={14} /></button>
              </div>
              <ul className="group-members">
                {members.map((profile) => (
                  <li key={profile.id}>
                    <i className={`led ${profile.external ? "connected" : profile.managed.state}${profile.managed.prompt ? " ask" : ""}`} />
                    <button className="link" onClick={() => open(profile.id)}>
                      <span className={`chip ${toneOf(profile.id)}`} aria-hidden="true" />{profile.name}</button>
                    <span className="quiet">{profile.managed.prompt ? t("Needs input")
                      : profile.managed.reconnect ? t("Reconnecting") : t(stateNames[profile.external ? "connected" : profile.managed.state])}</span>
                  </li>
                ))}
                {!members.length && <li className="quiet">{t("This group has no connections.")}</li>}
              </ul>
              <div className="row end-row">
                {running && <span className="quiet">{count(queue.waiting, "{n} connection waiting", "{n} connections waiting")}</span>}
                {members.some((profile) => profile.managed.reconnect || (live(profile) && !profile.external)) && (
                  <button className="ghost" disabled={busy} onClick={() => disconnect(group)}>{t("Disconnect group")}</button>
                )}
                {running ? <button className="ghost" onClick={cancel}>{t("Stop connecting")}</button> : (
                  <button className="action small" disabled={busy || Boolean(queue) || members.every(live)} onClick={() => connect(group)}>{t("Connect group")}</button>
                )}
              </div>
            </section>
          );
        })}
        {editing === groups.length && (
          <Editor initial={{ name: "", members: [] }} profiles={profiles} busy={busy} onSave={(next) => store(editing, next)} onCancel={() => setEditing(null)} />
        )}
      </div>
    </>
  );
}

function Editor({ initial, profiles, busy, onSave, onCancel }: {
  initial: Group; profiles: Profile[]; busy: boolean; onSave: (group: Group) => void; onCancel: () => void;
}) {
  const [name, setName] = useState(initial.name);
  const [members, setMembers] = useState(initial.members);
  // They connect in the order they were ticked.
  const toggle = (id: ProfileId) => setMembers((old) => old.includes(id) ? old.filter((member) => member !== id) : [...old, id]);
  const submit = (event: FormEvent) => { event.preventDefault(); onSave({ name, members }); };
  return (
    <form className="panel form" onSubmit={submit}>
      <label className="field"><span>{t("Name")}</span>
        <input required autoFocus maxLength={60} value={name} disabled={busy} onChange={(event) => setName(event.currentTarget.value)} /></label>
      <fieldset className="group-picker">
        <legend>{t("Connections, in the order you tick them")}</legend>
        {profiles.map((profile) => {
          const position = members.indexOf(profile.id);
          return (
            <label className="check" key={profile.id}>
              <input type="checkbox" checked={position >= 0} disabled={busy} onChange={() => toggle(profile.id)} />
              <span className={`chip ${toneOf(profile.id)}`} aria-hidden="true" />{profile.name}
              {position >= 0 && <span className="quiet">{position + 1}</span>}
            </label>
          );
        })}
      </fieldset>
      <div className="row end-row">
        <button type="button" className="ghost" onClick={onCancel}>{t("Cancel")}</button>
        <button className="action small" disabled={busy || !members.length}>{t("Save")}</button>
      </div>
    </form>
  );
}
