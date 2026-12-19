"use strict";
// This file also runs in a dedicated, network-disabled Web Worker.
const MiB = 1024 * 1024;
const maxPackage = 32 * MiB;
const decoder = new TextDecoder("utf-8", { fatal: true });
const byteOrder = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let crc = i;
  for (let j = 0; j < 8; j++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xEDB88320 : 0);
  byteOrder[i] = crc;
}

function validate(ok, reason = "The package is incomplete or malformed.") {
  if (!ok) throw new Error(reason);
}
function crc32(data) {
  let c = -1;
  for (const byte of data) c = (c >>> 8) ^ byteOrder[(c ^ byte) & 255];
  return (~c) >>> 0;
}

async function inflate(data, size) {
  let transform;
  try { transform = new DecompressionStream("deflate-raw"); }
  catch { throw new Error("This browser needs support for raw DEFLATE. Try a recent Chromium or Firefox browser."); }
  const reader = new Blob([data]).stream().pipeThrough(transform).getReader();
  const out = new Uint8Array(size);
  let n = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      validate(n + value.length <= size, "Archive inflated beyond its declared size.");
      out.set(value, n);
      n += value.length;
    }
    validate(n === size);
    return out;
  } finally { await reader.cancel().catch(() => {}); }
}

async function unpack(buffer) {
  validate(buffer.byteLength <= maxPackage, "Select an archive of at most 32 MiB.");
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);
  const u32 = i => view.getUint32(i, true);
  const u16 = i => view.getUint16(i, true);
  let start = 0;
  validate(bytes.length >= 22);
  if (u32(0) === 0x34327243) {
    const version = u32(4);
    validate([2, 3].includes(version), "Only CRX2 and CRX3 are supported.");
    start = version === 3 ? 12 + u32(8) : 16 + u32(8) + u32(12);
    validate(start <= 4 * MiB && start + 22 <= bytes.length, "Invalid CRX header.");
  }
  validate(u32(start) === 0x04034b50, "Choose a CRX, XPI or ZIP extension package.");
  let end = bytes.length - 22;
  const floor = Math.max(start, end - 65535);
  while (end >= floor && !(u32(end) === 0x06054b50 && end + 22 + u16(end + 20) === bytes.length)) end--;
  validate(end >= floor, "ZIP directory missing.");
  const count = u16(end + 10);
  validate(u32(end + 4) === 0 && u16(end + 8) === count && count > 0 && count <= 3000,
    "Choose a single, non-ZIP64 archive with 1 to 3,000 entries.");
  const central = start + u32(end + 16);
  validate(central + u32(end + 12) === end);
  const files = new Map(), seen = new Set(), ranges = [], pending = [];
  let cursor = central, allSize = 0, textSize = 0, skipped = 0;
  for (let i = 0; i < count; i++) {
    validate(cursor + 46 <= end && u32(cursor) === 0x02014b50);
    const flags = u16(cursor + 8), method = u16(cursor + 10);
    const crc = u32(cursor + 16), packed = u32(cursor + 20), size = u32(cursor + 24);
    const length = u16(cursor + 28), local = start + u32(cursor + 42);
    validate(!(flags & 0x2041) && [0, 8].includes(method) && u16(cursor + 34) === 0,
      "Encrypted, split or unsupported ZIP entries.");
    validate(length && length <= 1024 && cursor + 46 + length <= end);
    const name = decoder.decode(bytes.subarray(cursor + 46, cursor + 46 + length));
    const key = name.normalize("NFC").toLowerCase();
    validate(name.length>0 && !seen.has(key) && !/[\\:\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/u.test(name)
      && !name.startsWith("/") && !name.includes("//") && !name.split("/").some(p => p === "." || p === ".."),
      "Duplicate or unsafe path in archive.");
    seen.add(key);
    cursor += 46 + length + u16(cursor + 30) + u16(cursor + 32);
    validate(local + 30 <= central && u32(local) === 0x04034b50 && u16(local + 8) === method &&
      flags === u16(local + 6) && u16(local + 26) === length);
    const dataStart = local + 30 + length + u16(local + 28);
    validate(dataStart + packed <= central && decoder.decode(bytes.subarray(local + 30, local + 30 + length)) === name);
    if (!(flags & 8)) validate(u32(local + 14) === crc && u32(local + 18) === packed && u32(local + 22) === size);
    let recordEnd = dataStart + packed;
    if (flags & 8) {
      const matches = n => n + 12 <= central && u32(n) === crc && u32(n+4) === packed && u32(n+8) === size;
      if (matches(recordEnd)) recordEnd += 12;
      else {
        validate(recordEnd+16<=central && u32(recordEnd)===0x08074b50 && matches(recordEnd+4),
          "Missing or inconsistent ZIP data descriptor.");
        recordEnd += 16;
      }
    }
    validate(method !== 0 || packed === size, "Invalid uncompressed ZIP size.");
    ranges.push([local,recordEnd]);
    allSize += size;
    validate(allSize <= 96 * MiB, "More than 96 MiB of declared content.");
    if (name.endsWith("/")) { validate(size === 0); continue; }
    if (!/\.(?:[cm]?js|jsx|ts|tsx|html?|xhtml|css|json|svg|xml|txt|vue)$/i.test(name)) { skipped++; continue; }
    textSize += size;
    validate(size <= 8 * MiB && textSize <= 32 * MiB, "Text limits exceeded (8 MiB per file, 32 MiB total).");
    pending.push({name,method,packed,dataStart,crc,size});
  }
  validate(cursor === end);
  ranges.sort((a,b) => a[0] - b[0]);
  for (let i = 1; i < ranges.length; i++) validate(ranges[i][0] >= ranges[i-1][1], "Overlapping ZIP records.");
  // Inspect every entry boundary and the total budget before decompressing any text.
  validate(pending.some(e => e.name === "manifest.json"), "Missing manifest.json at the root of the package.");
  for (const {name,method,packed,dataStart,crc,size} of pending) {
    const data = bytes.subarray(dataStart, dataStart + packed);
    const raw = method === 8 ? await inflate(data, size) : data;
    validate(raw.length === size && crc32(raw) === crc, "ZIP checksum or size mismatch.");
    files.set(name, decoder.decode(raw));
  }
  return { files, skipped };
}

const permissionRules = new Map([
  ["<all_urls>", [22, "Access across all supported sites", "Check why the extension needs access beyond the sites it serves."]],
  ["cookies", [16, "Cookie access", "Can work with cookies for hosts where it has the necessary access."]],
  ["clipboardRead", [14, "Clipboard read access", "Pasted content may contain private information. Check when reading is needed."]],
  ["clipboardWrite", [4, "Clipboard write access", "Can change what gets pasted into other apps."]],
  ["history", [14, "Browsing history", "Allows access to browsing history."]],
  ["tabs", [6, "Tab metadata", "Can expose sensitive tab properties such as URLs and titles."]],
  ["scripting", [8, "Script injection permission", "Allows script injection when combined with the required site access."]],
  ["webRequest", [10, "Web request visibility", "May observe requests within the extension’s allowed scope."]],
  ["webRequestBlocking", [12, "Blocking web requests", "Can affect requests where the platform allows it."]],
  ["proxy", [18, "Proxy control", "Review changes to browser network routing."]],
  ["nativeMessaging", [18, "Native application messaging", "Can communicate with compatible installed applications."]],
  ["debugger", [20, "Browser debugging access", "Powerful access to attached debugging targets."]],
  ["downloads", [6, "Downloads access", "May manage and inspect downloads."]],
  ["management", [12, "Extension management", "May inspect or manage installed extensions."]],
  ["geolocation", [10, "Location permission", "May request access to the device’s location."]],
  ["privacy", [8, "Privacy settings", "May alter supported browser privacy settings."]],
  ["bookmarks", [6, "Bookmark access", "May read or modify bookmarks."]]
]);

const patterns = [
  ["keyboard", /(?:addEventListener\s*\(\s*["'`](?:keydown|keyup|keypress)["'`]|\bonkey(?:down|up|press)\s*=)/ig, 8, "Keyboard listener", "Often used for shortcuts. Check the listener’s scope and what happens to input."],
  ["clipboard", /(?:\bclipboard\s*(?:\?\.|\.)\s*read(?:Text)?\s*\(|\bexecCommand\s*\(\s*["']paste["'])/ig, 12, "Clipboard read reference", "Look for an explicit user action and how the returned text is handled."],
  ["dynamic", /(?:\beval\s*\(|\bnew\s+Function\s*\()/g, 14, "Dynamic code reference", "Review how strings are converted to executable code."],
  ["cookie", /(?:\bdocument\s*\.\s*cookie\b|\b(?:chrome|browser)\s*\.\s*cookies\b)/g, 10, "Cookie API reference", "Inspect why the extension interacts with cookies."],
  ["beacon", /\bsendBeacon\s*\(/g, 6, "Background transmission reference", "Check the destination and data supplied to sendBeacon."],
  ["http", /\bhttp:\/\/(?!localhost\b|127\.0\.0\.1\b|\*|www\.w3\.org\/)[a-z0-9]/ig, 8, "Plain HTTP literal", "A URL string may represent a link, example, or request. Check whether data travels over HTTP."],
  ["location", /\bgeolocation\s*\.\s*(?:getCurrentPosition|watchPosition)\s*\(/g, 10, "Location API reference", "Review whether location is essential for the feature."],
  ["fingerprint", /\b(?:toDataURL|getImageData|readPixels)\s*\(/g, 4, "Canvas or graphics readback", "May support image processing or identification. This match alone cannot establish tracking."]
];

function analyze(files, skipped = 0) {
  let m;
  try { m = JSON.parse(files.get("manifest.json")); }
  catch { throw new Error("Cannot parse manifest.json as JSON."); }
  validate(m && [2,3].includes(m.manifest_version) && typeof m.name === "string" && m.name.trim().length &&
    typeof m.version === "string" && m.version.trim().length, "Expected a Manifest V2 or V3 extension with a name and version.");
  const clean = s => s.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/gu, " ").slice(0, 150);
  const perms = new Map(), findings = [], domains = new Map();
  const extId = m.browser_specific_settings?.gecko?.id ?? m.applications?.gecko?.id ?? "";
  validate(typeof extId === "string", "Invalid Firefox extension identifier.");
  let declarations = 0;
  const push = (values, source, optional) => {
    if (values === undefined) return;
    validate(Array.isArray(values), "Invalid permission or content-script declaration.");
    for (const name of values) {
      validate(++declarations<=12000, "Too many permission entries.");
      validate(typeof name === "string" && name.trim().length > 0 && name.length <= 1024 && !/[\x00-\x1f\u202a-\u202e\u2066-\u2069]/u.test(name),
        "Unsupported permission entry.");
      const id = JSON.stringify([source, name]);
      if (!perms.has(id)) perms.set(id, {name, source, optional});
      validate(perms.size <= 3000, "Too many permission declarations.");
    }
  };
  push(m.permissions, "Permission", false);
  push(m.host_permissions, "Host", false);
  push(m.optional_permissions, "Optional", true);
  push(m.optional_host_permissions, "Optional host", true);
  validate(m.content_scripts === undefined || Array.isArray(m.content_scripts));
  for (const c of m.content_scripts || []) {
    validate(Array.isArray(c?.matches) && c.matches.length > 0, "Invalid content-script matches.");
    push(c.matches, "Content script", false);
  }
  const permissionPoints = new Map();
  for (const {name, source, optional} of perms.values()) {
    const key = /^(?:\*|https?|wss?):\/\/\*\//i.test(name) ? "<all_urls>" : name;
    const rule = permissionRules.get(key);
    if (!rule) continue;
    const [value, title, description] = rule;
    const points = optional ? Math.ceil(value / 2) : value;
    if ((permissionPoints.get(key)?.points || 0) < points)
      permissionPoints.set(key, {id:"permission:"+key, type:"Permission", title, description, points,
        locations:["manifest.json · " + source + " · " + name], count:1});
  }
  findings.push(...permissionPoints.values());
  const code = new Map();
  let references = 0;
  for (const [file, text] of files) {
    const matches = [];
    for (const [id, regex, points, title, description] of patterns) {
      if (id !== "http" && !/\.(?:[cm]?js|jsx|ts|tsx|html?|xhtml|vue|svg)$/i.test(file)) continue;
      for (const match of text.matchAll(regex)) {
        validate(++references <= 60000, "Too many references for an interactive review.");
        if (!code.has(id)) code.set(id, {id:"code:"+id, type:"Code", title, points, description, locations:[], count:0});
        const entry = code.get(id);
        if (++entry.count <= 12) matches.push([match.index, entry]);
      }
    }
    const url = /(?:\b(?:https?|wss?):|\*:)(?:\\?\/){2}(?:\*\.)?([a-z0-9._-]{1,253}|\[[a-f0-9:]{2,45}\])(?=[:/?#\s"'\\`),<\]}]|$)/ig;
    for (const match of text.matchAll(url)) {
      validate(++references <= 60000, "Too many references for an interactive review.");
      const host = match[1].toLowerCase().replace(/\.$/, "");
      if (!host || host === "localhost" || host === "[::1]" || host.startsWith("127.")) continue;
      if (!domains.has(host)) domains.set(host, {host, count:0, locations:[]});
      validate(domains.size <= 1000, "More than 1,000 literal hosts. Review the package manually.");
      const entry = domains.get(host);
      if (++entry.count <= 12) matches.push([match.index, entry]);
    }
    let offset = 0, line = 1;
    matches.sort((a,b) => a[0] - b[0]);
    for (const [at, entry] of matches) {
      for (; offset < at; offset++) if (text.charCodeAt(offset) === 10) line++;
      const loc = file + ":" + line;
      if (!entry.locations.includes(loc)) entry.locations.push(loc);
    }
  }
  findings.push(...code.values());
  findings.sort((a,b) => b.points - a.points);
  const raw = findings.reduce((sum,x) => sum + x.points, 0);
  return {name:clean(m.name), version:clean(m.version), manifestVersion:m.manifest_version,
    id:clean(extId),
    inspected:files.size, skipped, score:Math.min(100, raw), raw, findings,
    permissions:[...perms.values()], domains:[...domains.values()].sort((a,b) => b.count - a.count || a.host.localeCompare(b.host))};
}

function changes(old, current) {
  const describe = r => new Set([
    ...r.permissions.map(x => x.source + " · " + x.name),
    ...r.domains.map(x => "Domain · " + x.host),
    ...r.findings.filter(x => x.type === "Code").map(x => "Code · " + x.title)
  ]);
  const a = describe(old), b = describe(current);
  return {added:[...b].filter(k => !a.has(k)), removed:[...a].filter(k => !b.has(k)),
    delta:current.score - old.score,
    mismatch:old.name !== current.name || Boolean(old.id && current.id && old.id !== current.id)};
}

if (typeof self !== "undefined" && typeof document === "undefined") {
  self.onmessage = async event => {
    try {
      const { files, skipped } = await unpack(event.data);
      const result = analyze(files, skipped);
      if (self.crypto?.subtle) {
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", event.data));
        result.sha256 = Array.from(digest,b=>b.toString(16).padStart(2,"0")).join("");
      }
      self.postMessage({result});
    } catch (error) {
      self.postMessage({error: error instanceof RangeError ? "Invalid archive boundaries." : error.message});
    }
  };
}
if (typeof module !== "undefined") module.exports = { unpack, analyze, changes, crc32 };
