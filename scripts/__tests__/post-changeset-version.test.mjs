import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "..", "post-changeset-version.mjs");
const OLD = "0.7.0";
const NEW = "0.8.0";

// A copy of the files the script edits, at OLD, with the npm packages already at NEW.
function fixture() {
  const root = mkdtempSync(join(tmpdir(), "post-changeset-version-"));
  const files = {
    "bindings/nodejs/package.json": JSON.stringify({ name: "@oidc-exchange/node", version: NEW }),
    "bindings/lambda/package.json": JSON.stringify({ name: "@oidc-exchange/lambda", version: NEW }),
    "Cargo.toml": `[workspace]\n\n[workspace.package]\nversion = "${OLD}"\n`,
    "bindings/python/pyproject.toml": `[project]\nname = "oidc-exchange"\nversion = "${OLD}"\n`,
    "config/signing-path-policy.json": JSON.stringify({
      a: [`oidc-exchange-adapters@${OLD}`],
      b: [`oidc-exchange-adapters@${OLD}`],
    }),
    "README.md": `v${OLD} and v${OLD}\n`,
    "apps/website/src/content/docs/getting-started/installation.md": `v${OLD} `.repeat(4),
    "apps/website/src/content/docs/getting-started/quick-start.md": `v${OLD} `.repeat(2),
    "examples/nodejs/express/package.json": `{ "dependencies": { "@oidc-exchange/node": "^${OLD}" } }\n`,
    "examples/nodejs/hono/package.json": `{ "dependencies": { "@oidc-exchange/node": "^${OLD}" } }\n`,
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
    "apps/website/src/versions.json": "[]\n",
  };
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  mkdirSync(join(root, "scripts"));
  copyFileSync(SCRIPT, join(root, "scripts/post-changeset-version.mjs"));
  // `cargo`, `uv` and `pnpm` succeed without doing anything.
  const bin = join(root, ".bin");
  mkdirSync(bin);
  for (const tool of ["cargo", "uv", "pnpm"]) {
    writeFileSync(join(bin, tool), "#!/bin/sh\nexit 0\n");
    chmodSync(join(bin, tool), 0o755);
  }
  return root;
}

function run(root) {
  return spawnSync(process.execPath, [join(root, "scripts/post-changeset-version.mjs")], {
    env: { ...process.env, PATH: `${join(root, ".bin")}:/usr/bin:/bin` },
    encoding: "utf8",
  });
}

function snapshot(root) {
  const files = {};
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) walk(path);
      else files[relative(root, path)] = readFileSync(path, "utf8");
    }
  };
  walk(root);
  return files;
}

test("a drifted example pin stops the projection before any file is written", (t) => {
  const root = fixture();
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(
    join(root, "examples/nodejs/hono/package.json"),
    `{ "dependencies": { "@oidc-exchange/node": "^0.6.0" } }\n`,
  );
  const before = snapshot(root);

  const failed = run(root);
  assert.notEqual(failed.status, 0, failed.stdout);
  assert.match(failed.stderr, /examples\/nodejs\/hono\/package\.json/);
  assert.deepEqual(snapshot(root), before);

  // Once the example is fixed, running again projects everything.
  writeFileSync(
    join(root, "examples/nodejs/hono/package.json"),
    `{ "dependencies": { "@oidc-exchange/node": "^${OLD}" } }\n`,
  );
  const fixed = run(root);
  assert.equal(fixed.status, 0, fixed.stderr);
  const after = snapshot(root);
  assert.match(after["Cargo.toml"], new RegExp(`version = "${NEW}"`));
  assert.match(after["bindings/python/pyproject.toml"], new RegExp(`version = "${NEW}"`));
  for (const example of ["express", "hono"]) {
    assert.match(after[`examples/nodejs/${example}/package.json`], new RegExp(`"\\^${NEW}"`));
  }
  assert.equal(after["README.md"], `v${NEW} and v${NEW}\n`);
  assert.equal(JSON.parse(after["apps/website/src/versions.json"])[0].version, NEW);
});

test("a doc with the wrong number of tag pins stops the projection before any file is written", (t) => {
  const root = fixture();
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(join(root, "README.md"), `v${OLD}\n`);
  const before = snapshot(root);

  const failed = run(root);
  assert.notEqual(failed.status, 0, failed.stdout);
  assert.match(failed.stderr, /README\.md: expected 2/);
  assert.deepEqual(snapshot(root), before);
});

test("a pin written with spaces around its colon is bumped", (t) => {
  const root = fixture();
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const manifest = "examples/nodejs/hono/package.json";
  writeFileSync(join(root, manifest), `{ "dependencies": { "@oidc-exchange/node" : "^${OLD}" } }\n`);

  const result = run(root);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(
    readFileSync(join(root, manifest), "utf8"),
    `{ "dependencies": { "@oidc-exchange/node" : "^${NEW}" } }\n`,
  );
});
