// Fast consistency checks, run by dev.ps1 -Test: versions, AGENTS.md, links, translations, line endings.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

process.chdir(join(dirname(fileURLToPath(import.meta.url)), ".."));
const read = (path) => readFileSync(path, "utf8");
const problems = [];
const files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], { encoding: "utf8" })
  .split("\n").filter((path) => path && existsSync(path));
const agents = read("AGENTS.md");

const version = JSON.parse(read("package.json")).version;
const lock = JSON.parse(read("package-lock.json"));
const found = {
  "package-lock.json": lock.version,
  "package-lock.json (packages)": lock.packages[""].version,
  "src-tauri/tauri.conf.json": JSON.parse(read("src-tauri/tauri.conf.json")).version,
  "src-tauri/Cargo.toml": /^version = "(.+)"/m.exec(read("src-tauri/Cargo.toml"))?.[1],
  "src-tauri/Cargo.lock": /name = "vpnmosaic"\r?\nversion = "(.+)"/.exec(read("src-tauri/Cargo.lock"))?.[1],
  "AGENTS.md": /Current version: \*\*(.+?)\*\*/.exec(agents)?.[1],
};
for (const [path, value] of Object.entries(found)) {
  if (value !== version) problems.push(`${path} says version ${value}; package.json says ${version}.`);
}

// AGENTS.md names every source file, and no file that is gone.
for (const path of files.filter((path) => /^(src-tauri\/(src|helpers|tests)|tools)\/.*\.(rs|css|mjs|ps1|sh|py)$/.test(path))) {
  if (!agents.includes(basename(path))) problems.push(`AGENTS.md does not mention ${path}.`);
}
for (const [, name] of agents.matchAll(/`([\w./-]+\.(?:rs|css|tsx?|mjs|ps1|sh|py))`/g)) {
  if (!files.some((path) => path === name || path.endsWith(`/${name}`))) problems.push(`AGENTS.md mentions ${name}, which does not exist.`);
}

for (const path of files.filter((path) => path.endsWith(".md"))) {
  for (const [, link] of read(path).matchAll(/\]\((?!https?:|#)([^)#\s]+)[^)]*\)/g)) {
    if (!existsSync(join(dirname(path), link))) problems.push(`${path} links to ${link}, which does not exist.`);
  }
}

const spanish = read("src-tauri/src/desktop/ui/spanish.rs");
for (const path of files.filter((path) => /^src-tauri\/src\/desktop\/ui\/.*\.rs$/.test(path))) {
  const text = read(path).split("#[cfg(test)]\nmod tests")[0];
  const strings = [...text.matchAll(/\btf?\(\s*"((?:[^"\\]|\\.)*)"/g), ...text.matchAll(/\bcount\([^"()]*(?:\([^()]*\))?[^"()]*"([^"]+)",\s*"([^"]+)"/g)];
  for (const string of strings.flatMap((match) => match.slice(1))) {
    if (!spanish.includes(`("${string}", "`)) problems.push(`spanish.rs has no Spanish for "${string}" (${path}).`);
  }
}

for (const path of files.filter((path) => /\.(sh|py)$/.test(path))) {
  if (read(path).includes("\r")) problems.push(`${path} must have LF line endings.`);
}

console.log(problems.length ? [...new Set(problems)].join("\n") : "Project checks passed.");
process.exitCode = problems.length ? 1 : 0;
