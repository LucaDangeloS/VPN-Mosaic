/** A connection slot, vpn1 to vpn250 (planner::Profile). */
export type ProfileId = `vpn${number}`;
/** Slot number, for ordering (vpn2 before vpn10). */
export const slotOf = (id: ProfileId) => Number(id.slice(3)) || 0;
/** Colour class of a connection: eight tones, repeating by slot number. */
export const toneOf = (id: ProfileId) => `tone-${(Math.max(slotOf(id), 1) - 1) % 8}`;
export type State = "idle" | "starting" | "connected" | "stopping" | "failed";
export const stateNames: Record<State, string> = {
  idle: "Offline", starting: "Connecting", connected: "Online", stopping: "Disconnecting", failed: "Failed",
};
export type TunnelMode = "off" | "split" | "full" | "learn";
/** Where a connection's tunnel runs. */
export type Backend = "wsl" | "native";
export type Backends = { wsl: boolean; native: boolean; helper: boolean; preferred: Backend };
/** What the VPN asks for. Only "password" (the account password) can come from Credential Manager. */
export type PromptKind = "username" | "password" | "code" | "other";
export type Prompt = { text: string; secret: boolean; kind: PromptKind };
export type Session = {
  profile: ProfileId; state: State; detail: string; mode: TunnelMode | null; prompt: Prompt | null; notice: string | null;
  /** After an unexpected drop: the attempt running now (seconds null) or the next one. */
  reconnect: { attempt: number; limit: number; seconds: number | null } | null;
};
/** Connections started together, one after another. */
export type Group = { name: string; members: ProfileId[] };
export type Learned = {
  networks: { cidr: string; hits: number; hosts: string[] }[];
  suffixes: { suffix: string; names: string[] }[];
};
export type DnsPlan = { suffixes: string[]; servers: string[]; address: string | null; blocked: string | null };
export type Authentication = "password" | "saml";
export type VpnKind = "fortinet" | "openvpn";
export type OpenVpnSource = {
  path: string; hash: string; transport: "udp" | "tcp"; password: boolean;
  remotes?: { host: string; port: number; transport: "udp" | "tcp" }[]; random?: boolean; encryptedKey?: boolean;
};
export const vpnKinds: { id: VpnKind; name: string; short: string }[] = [
  { id: "fortinet", name: "Fortinet SSL VPN", short: "Forti" },
  { id: "openvpn", name: "OpenVPN", short: "OpenVPN" },
];
export type Connection = {
  kind?: VpnKind;
  ovpn?: OpenVpnSource;
  name: string;
  host: string;
  port: number;
  username: string;
  networks: string[];
  excluded: string[];
  authentication: Authentication;
  samlPort: number;
  autoDetect: boolean;
  keepAlive?: boolean;
  rememberPassword?: boolean;
  autoReconnect?: boolean;
  backend?: Backend;
};
export type DnsSettings = { suffixes: string[]; servers: string[] };
export type Detected = { networks: string[]; servers: string[]; suffixes: string[]; fullTunnel: boolean };
export type Profile = {
  id: ProfileId; name: string; gateway: string; connection: Connection | null; managed: Session; external: boolean;
  externalLabel?: string | null; blocked: string | null; dns: DnsPlan; manualDns: DnsSettings; detected: Detected | null;
  unrouted: string[]; savedPassword: boolean; sessionNetworks: string[]; sessionExcluded: string[];
};
export type Origin = "manual" | "detected" | "learned" | "session";
export type Mapping = {
  profile: ProfileId; original: string; alias: string | null; conflicts: string[]; blocked: string | null; origin: Origin;
};
export type RouteRow = { cidr: string; source: string; owner: ProfileId | null };
export type Snapshot = {
  profiles: Profile[]; mappings: Mapping[]; routes: RouteRow[]; canAdd: boolean; groups: Group[]; inventoryError: string | null; leftovers: string[];
};
export type CertificateReview = {
  certificate: { fingerprint: string; subject: string; issuer: string; expires: string; nameMatches: boolean; chainTrusted: boolean };
  previousFingerprint: string | null;
};
/** Per-second traffic of a connected session (Controller::traffic_views). */
export type Traffic = {
  profile: ProfileId; history: ([number, number] | null)[]; down: number | null; up: number | null;
  totalDown: number; totalUp: number; connectedSince: number | null; healthy: boolean;
};
export type Recent = {
  address: string; port: number; application: string; name: string | null; via: ProfileId | null; original: string | null; lastSeen: number;
};
export type Inspection = {
  query: string; address: string; name: string | null; via: ProfileId | null; original: string | null;
  rule: Mapping | null; windowsRoute: [string, string] | null; dns: ProfileId | null;
  equivalents: { profile: ProfileId; address: string; original: string; connected: boolean }[];
  candidates: { profile: ProfileId; eligible: boolean }[];
  sessionRules: [ProfileId, "via" | "direct"][]; pending: boolean; public: boolean;
};
export type OverviewRow = { profile: ProfileId; name: string; kind: VpnKind; session: Session };

/** 1234567 → "1.2 MB". */
export function bytes(value: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let index = 0;
  while (value >= 1000 && index < units.length - 1) { value /= 1000; index++; }
  return `${value >= 100 || index === 0 ? Math.round(value) : value.toFixed(1)} ${units[index]}`;
}
export const rate = (value: number | null) => value === null ? "–" : `${bytes(value)}/s`;
/** Seconds → "1 h 05 min", "4 min", "12 s". */
export function duration(seconds: number): string {
  if (seconds < 60) return `${Math.max(0, Math.floor(seconds))} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  return `${Math.floor(minutes / 60)} h ${String(minutes % 60).padStart(2, "0")} min`;
}
