#!/usr/bin/env node
// MIT. Fail-closed SPDX & LICENSE boundary verifier (Gate c).
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const pkgPath = join(root, "package.json");
const licensePath = join(root, "LICENSE");

const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
if (pkg.license !== "MIT") {
  console.error(`[verify:license] FAIL: package.json license must be "MIT", got ${JSON.stringify(pkg.license)}`);
  process.exit(1);
}

const rawLicense = readFileSync(licensePath, "utf8").replace(/\r\n/g, "\n").trim();
const expectedBody = [
  "Permission is hereby granted, free of charge, to any person obtaining a",
  "copy of this software and associated documentation files (the",
  '"Software"), to deal in the Software without restriction, including',
  "without limitation the rights to use, copy, modify, merge, publish,",
  "distribute, sublicense, and/or sell copies of the Software, and to",
  "permit persons to whom the Software is furnished to do so, subject to",
  "the following conditions:",
  "",
  "The above copyright notice and this permission notice shall be included",
  "in all copies or substantial portions of the Software.",
  "",
  'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR',
  "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,",
  "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL",
  "THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR",
  "OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,",
  "ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR",
  "OTHER DEALINGS IN THE SOFTWARE.",
].join("\n");

const lines = rawLicense.split("\n");
if (lines[0] !== "MIT License" || lines[1] !== "" || !/^Copyright \(c\) \d{4}(-\d{4})? .+$/.test(lines[2]) || lines[3] !== "") {
  console.error("[verify:license] FAIL: LICENSE header does not match canonical MIT format.");
  process.exit(1);
}
const actualBody = lines.slice(4).join("\n");
if (actualBody !== expectedBody) {
  console.error("[verify:license] FAIL: LICENSE body diverges from pure canonical MIT text (extra notes or edits detected).");
  process.exit(1);
}

const COPYLEFT_RE = /\b(A?GPL|LGPL|SSPL|EUPL|CC-BY-SA)\b/i;
const visited = new Set();

function checkRuntimeDep(depName) {
  if (visited.has(depName)) return;
  visited.add(depName);
  const depPkgPath = join(root, "node_modules", depName, "package.json");
  if (!existsSync(depPkgPath)) {
    console.error(`[verify:license] FAIL: runtime dependency "${depName}" is not installed in node_modules.`);
    process.exit(1);
  }
  const depPkg = JSON.parse(readFileSync(depPkgPath, "utf8"));
  const lic = typeof depPkg.license === "string" ? depPkg.license : JSON.stringify(depPkg.license ?? "");
  if (!lic || COPYLEFT_RE.test(lic)) {
    console.error(`[verify:license] FAIL: copyleft or missing license on runtime dependency "${depName}": ${lic}`);
    process.exit(1);
  }
  for (const child of Object.keys(depPkg.dependencies ?? {})) {
    checkRuntimeDep(child);
  }
}

for (const dep of Object.keys(pkg.dependencies ?? {})) {
  checkRuntimeDep(dep);
}

console.log(
  `[verify:license] OK: package.json=MIT, pure canonical MIT LICENSE, ${visited.size} runtime dep(s) verified copyleft-free.`
);
