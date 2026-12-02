import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import YAML from "yaml";
import { validateLockfileCoverage, validateWorkflow, validateWorkflowFile } from "../workflow-policy.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const WORKFLOW_DIRECTORY = join(REPO_ROOT, ".github/workflows");
const FIXTURE_DIRECTORY = join(REPO_ROOT, "scripts/__tests__/fixtures/workflow-policy");
const ATTESTATION_FIXTURE_DIRECTORY = join(
  REPO_ROOT,
  "scripts/__tests__/fixtures/workflow-policy-attestation",
);

function fixture(name) {
  const text = readFileSync(join(FIXTURE_DIRECTORY, name), "utf8");
  assert.ok(text.length > 0);
  assert.ok(name.endsWith(".yml"));
  return text;
}

test("all workflows parse and satisfy structural release policy", () => {
  const workflowNames = readdirSync(WORKFLOW_DIRECTORY).filter((name) => name.endsWith(".yml"));
  assert.equal(workflowNames.length, 8);
  for (const workflowName of workflowNames) {
    assert.deepEqual(
      validateWorkflowFile(join(WORKFLOW_DIRECTORY, workflowName), workflowName),
      [],
    );
  }
});

test("positive fixtures permit read-only locked validation and exact cross provisioning", () => {
  assert.deepEqual(validateWorkflow(fixture("valid.yml"), "fixture.yml"), []);
  assert.deepEqual(validateWorkflow(fixture("cross-valid.yml"), "fixture.yml"), []);
  assert.deepEqual(validateWorkflow(fixture("binstall-valid.yml"), "fixture.yml"), []);
  assert.deepEqual(validateWorkflow(fixture("maturin-valid.yml"), "fixture.yml"), []);
  assert.deepEqual(validateWorkflow(fixture("cosign-valid.yml"), "fixture.yml"), []);
});

test("negative fixtures reject each authority and tool-resolution violation", () => {
  const expected = new Map([
    ["workflow-write.yml", "workflow permissions forbidden"],
    ["unauthorized-write.yml", "unauthorized actions: write"],
    ["unpinned-action.yml", "action is not pinned"],
    ["persisted-checkout.yml", "checkout persists credentials"],
    ["dynamic-tool.yml", "dynamic command"],
    ["non-frozen-install.yml", "non-frozen pnpm install"],
    ["publish-bypass.yml", "publish-npm bypasses validation or artifacts"],
    ["cross-missing-version.yml", "literal exact stable --version"],
    ["cross-variable-version.yml", "literal exact stable --version"],
    ["cross-range-version.yml", "literal exact stable --version"],
    ["cross-prerelease-version.yml", "literal exact stable --version"],
    ["binstall-missing-version.yml", "cargo binstall requires literal exact stable crate@version"],
    ["binstall-range-version.yml", "cargo binstall requires literal exact stable crate@version"],
    ["binstall-no-strategy.yml", "cargo binstall must use --strategies crate-meta-data"],
    ["binstall-quick-install.yml", "cargo binstall must use --strategies crate-meta-data"],
    ["maturin-missing-version.yml", "literal exact stable maturin-version"],
    ["maturin-latest-version.yml", "literal exact stable maturin-version"],
    ["maturin-range-version.yml", "literal exact stable maturin-version"],
    ["maturin-prerelease-version.yml", "literal exact stable maturin-version"],
    ["maturin-expression-version.yml", "literal exact stable maturin-version"],
    ["maturin-mismatch-version.yml", "does not match audited maturin 1.16.0"],
    ["cosign-missing-version.yml", "literal exact stable cosign-release"],
    ["cosign-range-version.yml", "literal exact stable cosign-release"],
    ["cosign-latest-version.yml", "literal exact stable cosign-release"],
    ["cosign-prerelease-version.yml", "literal exact stable cosign-release"],
  ]);
  assert.equal(expected.size, 25);
  for (const [name, message] of expected) {
    const errors = validateWorkflow(fixture(name), "fixture.yml");
    assert.ok(errors.length > 0, `${name} must fail`);
    assert.ok(
      errors.some((error) => error.includes(message)),
      `${name}: ${errors.join(", ")}`,
    );
  }
});

test("workflow fixtures are valid YAML objects", () => {
  const names = readdirSync(FIXTURE_DIRECTORY).filter((name) => name.endsWith(".yml"));
  assert.equal(names.length, 30);
  for (const name of names) assert.equal(typeof YAML.parse(fixture(name)).jobs, "object");
});


test("attestation policy fixtures reject broken subject and authority handoff", () => {
  const expected = new Map([
    ["missing-binary.yml", "missing pinned provenance action"],
    ["wrong-digest.yml", "platform image attestation uses wrong digest"],
    ["mutable-tag.yml", "mutable image tag attested"],
    ["missing-permissions.yml", "missing attestation permissions"],
    ["missing-dependency.yml", "release does not depend on attested artifacts"],
    ["unpinned-attestation.yml", "action is not pinned"],
  ]);
  assert.equal(expected.size, 6);
  for (const [name, message] of expected) {
    const text = readFileSync(join(ATTESTATION_FIXTURE_DIRECTORY, name), "utf8");
    const errors = validateWorkflow(text, "release.yml");
    assert.ok(errors.some((error) => error.includes(message)), `${name}: ${errors.join(", ")}`);
  }
  assert.deepEqual(
    validateWorkflow(
      readFileSync(join(ATTESTATION_FIXTURE_DIRECTORY, "valid.yml"), "utf8"),
      "release.yml",
    ),
    [],
  );
});

function oneStep(uses) {
  return [
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    permissions:",
    "      contents: read",
    "    steps:",
    `      - uses: ${uses}`,
    "",
  ].join("\n");
}

test("actions are referenced by exact release tag, with reviewed non-semver exceptions", () => {
  for (const uses of [
    "actions/setup-node@v7.1.0",
    "dtolnay/rust-toolchain@stable",
    "github/gh-actions-lock@verify/v0.5.1",
  ])
    assert.deepEqual(validateWorkflow(oneStep(uses), "fixture.yml"), [], uses);
  for (const uses of [
    "actions/setup-node@v7",
    "actions/setup-node@v7.1",
    "actions/setup-node@main",
    "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1",
    "actions/setup-node@v7.1.0-rc.1",
    "dtolnay/rust-toolchain@master",
    "github/gh-actions-lock@verify/v0",
  ]) {
    const errors = validateWorkflow(oneStep(uses), "fixture.yml");
    assert.ok(errors.some((e) => e.includes("action is not pinned to an exact release tag")), uses);
  }
});

test("job-level reusable workflow calls are refused by both validators", () => {
  const lock = [
    "version: 'v0.0.3'",
    "workflows:",
    "  '.github/workflows/fixture.yml':",
    "    - 'actions/setup-node@v7.1.0'",
    "dependencies:",
    "  'actions/setup-node@v7.1.0':",
    "    commit: 'sha1-949feb2413d6458794dcd2491c4babbbce0c15c1'",
    "",
  ].join("\n");
  for (const uses of [
    "octo-org/shared/.github/workflows/build.yml@v1.2.3",
    "octo-org/shared/.github/workflows/build.yml@main",
    "octo-org/shared/.github/workflows/build.yml@949feb2413d6458794dcd2491c4babbbce0c15c1",
    "./.github/workflows/ci.yml",
  ]) {
    const workflow = [
      oneStep("actions/setup-node@v7.1.0").trimEnd(),
      "  delegated:",
      "    permissions:",
      "      contents: read",
      `    uses: ${uses}`,
      "",
    ].join("\n");
    const expected = `fixture.yml:delegated: job-level reusable workflow calls are not permitted: ${uses}`;
    assert.deepEqual(validateWorkflow(workflow, "fixture.yml"), [expected], uses);
    assert.deepEqual(validateLockfileCoverage(workflow, "fixture.yml", lock), [expected], uses);
  }
});

test("every referenced action must be locked to a full commit in actions.lock", () => {
  const workflow = oneStep("actions/setup-node@v7.1.0").replace(
    "    steps:\n",
    "    steps:\n      - uses: Swatinem/rust-cache@v2.9.3\n",
  );
  const lock = (commit) =>
    [
      "version: 'v0.0.3'",
      "workflows:",
      "  '.github/workflows/fixture.yml':",
      "    - 'actions/setup-node@v7.1.0'",
      "    - 'swatinem/rust-cache@v2.9.3'",
      "dependencies:",
      "  'actions/setup-node@v7.1.0':",
      `    commit: '${commit}'`,
      "  'swatinem/rust-cache@v2.9.3':",
      "    commit: 'sha1-d1527c8f67ef9af357290475d4af4b0fab8f12e0'",
      "",
    ].join("\n");
  const full = "sha1-949feb2413d6458794dcd2491c4babbbce0c15c1";
  assert.deepEqual(validateLockfileCoverage(workflow, "fixture.yml", lock(full)), []);
  assert.ok(
    validateLockfileCoverage(workflow, "fixture.yml", lock("sha1-949feb2"))
      .some((e) => e.includes("not locked to a full commit")),
  );
  assert.ok(
    validateLockfileCoverage(workflow.replace("v7.1.0", "v7.2.0"), "fixture.yml", lock(full))
      .some((e) => e.includes("actions/setup-node@v7.2.0 has no actions.lock entry")),
  );
  assert.ok(
    validateLockfileCoverage(workflow, "other.yml", lock(full))
      .some((e) => e.includes("other.yml: not recorded in actions.lock")),
  );
});
