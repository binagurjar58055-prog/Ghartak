import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const pages = [
  "index.html", "login.html", "shopkeeper.html", "delivery.html",
  "admin.html", "admin-shops.html", "admin-users.html", "admin-settings.html"
];
const tempDir = mkdtempSync(join(tmpdir(), "ghartak-check-"));
let failures = 0;
let checkedScripts = 0;

try {
  for (const page of pages) {
    const html = readFileSync(page, "utf8");
    const withoutScripts = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "");
    const ids = [...withoutScripts.matchAll(/\bid\s*=\s*["']([^"']+)["']/gi)].map(match => match[1]);
    const seen = new Set();
    for (const id of ids) {
      if (seen.has(id)) {
        console.error(page + ": duplicate HTML id \"" + id + "\"");
        failures++;
      }
      seen.add(id);
    }

    for (const match of withoutScripts.matchAll(/<(?:a|link|script|img)\b([^>]*?)\b(?:href|src)\s*=\s*["']([^"']+)["'][^>]*>/gi)) {
      const target = match[2];
      if (/^(?:https?:|data:|blob:|mailto:|tel:|javascript:|#|\/)/i.test(target)) continue;
      const localPath = decodeURIComponent(target.split(/[?#]/, 1)[0]);
      if (localPath && !existsSync(resolve(dirname(page), localPath))) {
        console.error(page + ": missing local asset/link \"" + target + "\"");
        failures++;
      }
    }

    let index = 0;
    for (const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
      const attributes = match[1];
      const source = match[2];
      if (/\bsrc\s*=/i.test(attributes) || !source.trim()) continue;
      const isModule = /\btype\s*=\s*["']module["']/i.test(attributes);
      const extension = isModule ? "mjs" : "js";
      const file = join(tempDir, page.replace(/[^a-z0-9]/gi, "_") + "-" + index++ + "." + extension);
      writeFileSync(file, source);
      const result = spawnSync(process.execPath, ["--check", file], { encoding: "utf8" });
      checkedScripts++;
      if (result.status !== 0) {
        console.error(page + ": inline JavaScript syntax error\n" + (result.stderr || result.stdout));
        failures++;
      }
    }
  }
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}

if (failures) {
  console.error("GharTak checks failed: " + failures + " issue(s), " + checkedScripts + " inline script(s) checked.");
  process.exit(1);
}
console.log("GharTak checks passed: " + pages.length + " pages, " + checkedScripts + " inline script(s), no duplicate static IDs or missing local links.");
