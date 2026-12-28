// Writes THIRD-PARTY-LICENSES.txt: the license texts of every dependency that
// ends up in the packages for this platform. Needs `npm ci` in app/ first.
// Run from anywhere: node tools/third-party-licenses.mjs
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const run = (cmd, args) => execFileSync(cmd, args, { cwd: root, encoding: "utf8", maxBuffer: 1 << 28 });
const host = /^host: (.*)$/m.exec(run("rustc", ["-vV"]))[1].trim();
const meta = JSON.parse(run("cargo", ["metadata", "--format-version", "1", "--locked", "--filter-platform", host]));
const packages = new Map(meta.packages.map((p) => [p.id, p]));
const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));

// Follow normal dependencies only: build and dev dependencies are not shipped.
const seen = new Set();
const todo = [...meta.workspace_members];
while (todo.length) {
  const id = todo.pop();
  if (seen.has(id)) continue;
  seen.add(id);
  for (const d of nodes.get(id).deps) if (d.dep_kinds.some((k) => k.kind === null)) todo.push(d.pkg);
}

const deps = [];
for (const id of seen) {
  const p = packages.get(id);
  if (p.source === null) continue; // ours
  const url = `https://crates.io/crates/${p.name}/${p.version}`;
  deps.push({ name: p.name, version: p.version, license: p.license ?? "see text", url, authors: p.authors, dir: dirname(p.manifest_path) });
}
// Compiled into the frontend bundle.
for (const name of ["svelte", "@tauri-apps/api", "@tauri-apps/plugin-dialog"]) {
  const dir = join(root, "app/node_modules", name);
  const p = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  deps.push({ name, version: p.version, license: p.license, url: `https://www.npmjs.com/package/${name}/v/${p.version}`, authors: [], dir });
}
deps.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : 1));

const isLicense = /^(un)?licen[sc]e|^copying|^copyright|^notice/i;
function texts(dir) {
  const out = [];
  for (const f of readdirSync(dir).sort()) {
    const path = join(dir, f);
    if (!isLicense.test(f)) continue;
    if (statSync(path).isDirectory()) out.push(...readdirSync(path).sort().map((g) => join(path, g)).filter((g) => statSync(g).isFile()));
    else out.push(path);
  }
  return out.map((f) => readFileSync(f, "utf8").replace(/\r\n/g, "\n").trim()).filter(Boolean);
}

const byText = new Map();
const missing = [];
for (const d of deps) {
  const t = existsSync(d.dir) ? texts(d.dir) : [];
  if (!t.length) missing.push(d);
  for (const x of t) byText.set(x, [...(byText.get(x) ?? []), `${d.name} ${d.version}`]);
}

const line = "=".repeat(78);
let s = `Cohort is distributed under the MIT License. It contains the third-party
software listed here, under the licenses given. The source code of every
component, including those under the MPL-2.0, is available at its URL.

The AppImage also contains system libraries from Ubuntu 22.04 (GTK, WebKitGTK
and others). Their licenses are in usr/share/doc inside the AppImage, and their
source code is at https://packages.ubuntu.com/jammy/.

${line}
`;
for (const d of deps) s += `${d.name} ${d.version} | ${d.license} | ${d.url}\n`;
if (missing.length) {
  s += `\n${line}\nThese packages do not include a license text. The standard text of the license\nthey name applies (texts are below or at https://spdx.org/licenses/).\n\n`;
  for (const d of missing) s += `${d.name} ${d.version} | ${d.license}${d.authors.length ? ` | ${d.authors.join(", ")}` : ""}\n`;
}
for (const [text, users] of byText) s += `\n${line}\n${users.join(", ")}\n${line}\n\n${text}\n`;
writeFileSync(join(root, "THIRD-PARTY-LICENSES.txt"), s);
console.log(`${deps.length} packages, ${byText.size} license texts, ${missing.length} without their own text`);
