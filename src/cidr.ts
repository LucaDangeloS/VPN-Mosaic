// IPv4 ranges as plain numbers, for the address map.
import { t } from "./i18n";

export type Range = { start: number; size: number; prefix: number };

export function parse(cidr: string): Range | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr.trim());
  if (!match) return null;
  const octets = match.slice(1, 5).map(Number);
  const prefix = Number(match[5]);
  if (octets.some((octet) => octet > 255) || prefix > 32) return null;
  const size = 2 ** (32 - prefix);
  const address = ((octets[0] * 256 + octets[1]) * 256 + octets[2]) * 256 + octets[3];
  return { start: Math.floor(address / size) * size, size, prefix };
}

export function address(value: number): string {
  const octets = [24, 16, 8, 0].map((shift) => Math.floor(value / 2 ** shift) % 256);
  return octets.join(".");
}

export function format(range: Range): string {
  return `${address(range.start)}/${range.prefix}`;
}

export function supernet(range: Range, prefix: number): Range {
  const bits = Math.min(prefix, range.prefix);
  const size = 2 ** (32 - bits);
  return { start: Math.floor(range.start / size) * size, size, prefix: bits };
}

/** Whether an IPv4 address lies in a CIDR range. */
export function inside(ip: string, cidr: string): boolean {
  const host = parse(`${ip}/32`);
  const range = parse(cidr);
  return Boolean(host && range && range.start <= host.start && host.start < range.start + range.size);
}

export const overlaps =(a: Range, b: Range) => a.start < b.start + b.size && b.start < a.start + a.size;
export const contains = (outer: Range, inner: Range) => outer.start <= inner.start && inner.start + inner.size <= outer.start + outer.size;

const PRIVATE_BLOCKS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"].map((cidr) => parse(cidr)!);

/** The private block (or, for public space, the /8) a range lives in: one ruler each. */
export function block(range: Range): Range {
  return PRIVATE_BLOCKS.find((candidate) => contains(candidate, range)) ?? supernet(range, Math.min(8, range.prefix));
}

/** Gap in addresses between two disjoint ranges. */
export function gap(a: Range, b: Range): number {
  return a.start < b.start ? b.start - (a.start + a.size) : a.start - (b.start + b.size);
}

export function addresses(count: number): string {
  if (count >= 2 ** 20) return t("{n} addresses", { n: `${Math.round(count / 2 ** 20)}M` });
  if (count >= 2 ** 10) return t("{n} addresses", { n: `${Math.round(count / 2 ** 10)}K` });
  return t(count === 1 ? "{n} address" : "{n} addresses", { n: count });
}
