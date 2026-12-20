"use strict";
// Runs index.js as the action runs it (inputs as INPUT_* variables, the lab as the working
// directory), with the network stubbed (fetch-stub.js), and checks what it would publish.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const ACTION = path.join(__dirname, "..", "index.js");
const STUB = path.join(__dirname, "fetch-stub.js");
const META = { title: "A lab", description: "What it is.", question: "What is the flag?", category: "web", difficulty: 2, evidence_kind: "secret" };

// A lab folder from a map of relative paths to contents (a string, or { link: target }).
function lab(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "publish-lab-"));
  for (const [rel, content] of Object.entries({ ".ctf/metadata.json": JSON.stringify(META), ...files })) {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    if (typeof content === "object") fs.symlinkSync(content.link, p);
    else fs.writeFileSync(p, content, { mode: rel.startsWith("bin/") ? 0o755 : 0o644 });
  }
  return dir;
}

// Runs the action in `dir`: { status, stdout, stderr, input } where input is the publishLab input.
function run(dir, inputs = {}) {
  const capture = path.join(dir, "..", `${path.basename(dir)}.capture.json`);
  const env = {
    PATH: process.env.PATH,
    GITHUB_REPOSITORY: "CyberCTF/some-lab",
    GITHUB_SHA: "0123456789abcdef0123456789abcdef01234567",
    INPUT_CLIENT_ID: "id",
    INPUT_CLIENT_SECRET: "secret",
    INPUT_BACKEND_URL: "https://backend.invalid",
    INPUT_TOKEN_URL: "https://auth.invalid/token",
    INPUT_ISOTHRUM_VERSION: "3.0.0",
    INPUT_ISOLOOM_BIN: path.join(dir, "bin", "isoloom"),
    PUBLISH_CAPTURE: capture,
  };
  for (const [k, v] of Object.entries(inputs)) env[`INPUT_${k.toUpperCase()}`] = v;
  const r = spawnSync(process.execPath, ["--require", STUB, ACTION], { cwd: dir, env, encoding: "utf8" });
  const input = fs.existsSync(capture) ? JSON.parse(fs.readFileSync(capture, "utf8")).variables.input : null;
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, input };
}

const CLOUD = { "cloud/main.tf": 'output "app_url" { value = "http://x" }\n', "cloud/lab.yml": "# a cloud lab\nprovider: aws\nhourly_usd: 0.02\noutputs:\n  app: app_url\n" };
// An isoloom that records it was asked, then answers as Isoloom 3.0 does.
const ISOLOOM = "#!/bin/sh\necho called > \"$(dirname \"$0\")/called\"\necho '{\"ok\":true,\"specFormat\":\"v1\",\"isoloomVersion\":\"3.0.0\",\"problems\":[],\"warnings\":[]}'\n";

test("a cloud lab registers as CLOUD in its cloud, without asking Isoloom", () => {
  const dir = lab({ ...CLOUD, "bin/isoloom": ISOLOOM });
  const r = run(dir);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.input.runtime, "CLOUD");
  assert.deepEqual(r.input.providers, ["aws"]);
  assert.deepEqual([r.input.cloud, r.input.docker, r.input.vm], [true, false, false]);
  assert.equal(r.input.minIsothrum, "3.0.0");
  assert.ok(!("specFormat" in r.input) && !("minIsoloom" in r.input), JSON.stringify(r.input));
  assert.ok(!fs.existsSync(path.join(dir, "bin", "called")), "isoloom must not run for a cloud lab");
  assert.match(r.stdout, /Engine: cloud lab \(cloud\/lab\.yml\), isothrum 3\.0\.0/);
});

test("a cloud lab's provider may be quoted and carry a comment", () => {
  for (const [line, cloud] of [['provider: "gcp"  # Google', "gcp"], ["provider: 'azure'", "azure"]]) {
    const r = run(lab({ ...CLOUD, "cloud/lab.yml": `${line}\n` }));
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.input.providers, [cloud]);
  }
});

test("a cloud lab file that isn't one the action takes is refused before anything is sent", () => {
  for (const [files, says] of [
    [{ "cloud/lab.yml": "provider: digitalocean\n" }, /provider must be aws, azure or gcp/],
    [{ "cloud/lab.yml": "hourly_usd: 1\n" }, /must name its cloud once/],
    [{ "cloud/lab.yml": "provider: aws\nprovider: gcp\n" }, /must name its cloud once/],
    [{ "cloud/lab.yml": "vars:\n  provider: aws\n" }, /must name its cloud once/],
    [{ "cloud/lab.yml": "provider: aws; curl x\n" }, /provider must be aws, azure or gcp/],
    [{ "cloud/lab.yml": { link: "/etc/hostname" } }, /must be a regular file/],
    [{ "cloud/main.tf": undefined, "cloud/other.txt": "x" }, /holds no Terraform module/],
    [{ "isoloom.yml": "name: x\n" }, /not both/],
  ]) {
    const all = { ...CLOUD, ...files };
    for (const k of Object.keys(all)) if (all[k] === undefined) delete all[k];
    const r = run(lab(all));
    assert.notEqual(r.status, 0, JSON.stringify(files));
    assert.match(r.stderr, says, JSON.stringify(files));
    assert.equal(r.input, null, "nothing may be published");
  }
});

test("a lab of Isoloom's former cloud-services target still registers in its cloud", () => {
  const r = run(lab({ "bin/isoloom": ISOLOOM, "isoloom.yml": "name: x\n", ".isoloom/cloud-services/up.sh": "#!/bin/sh\n", ".isoloom/resolved.json": '{"cloud":{"provider":"gcp"}}' }));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.input.runtime, "CLOUD");
  assert.deepEqual(r.input.providers, ["gcp"]);
  assert.equal(r.input.specFormat, "V1");
});

test("a container lab still registers from its Isoloom spec", () => {
  const dir = lab({ "bin/isoloom": ISOLOOM, "isoloom.yml": "name: x\n", ".isoloom/docker/compose.yml": "services: {}\n" });
  const r = run(dir);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.input.runtime, "DOCKER");
  assert.deepEqual(r.input.providers, ["hosted"]);
  assert.deepEqual([r.input.specFormat, r.input.minIsoloom, r.input.minIsothrum], ["V1", "3.0.0", "3.0.0"]);
  assert.ok(fs.existsSync(path.join(dir, "bin", "called")), "isoloom validate --json must run");
});

test("a VM lab still registers its Vagrant providers", () => {
  const r = run(lab({ "bin/isoloom": ISOLOOM, "isoloom.yml": "name: x\n", ".isoloom/vagrant/Vagrantfile": "HOST_ARCH = 1\n" }));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.input.runtime, "VM");
  assert.deepEqual(r.input.providers, ["hyperv", "libvirt", "parallels", "qemu", "virtualbox", "vmware_desktop", "vmware_esxi"]);
});

test("isothrum_version is still required", () => {
  const r = run(lab(CLOUD), { isothrum_version: "" });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /isothrum_version/);
});

test("launch_minutes, when the lab declares it, is sent as launchMinutes", () => {
  const r = run(lab({ ...CLOUD, ".ctf/metadata.json": JSON.stringify({ ...META, launch_minutes: 18 }) }));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.input.launchMinutes, 18);
  assert.match(r.stdout, /Launch time: about 18 min/);
  for (const edge of [1, 600]) {
    const e = run(lab({ ...CLOUD, ".ctf/metadata.json": JSON.stringify({ ...META, launch_minutes: edge }) }));
    assert.equal(e.status, 0, e.stderr);
    assert.equal(e.input.launchMinutes, edge);
  }
});

test("without launch_minutes, no launchMinutes key is sent (an older backend still takes the lab)", () => {
  const r = run(lab(CLOUD));
  assert.equal(r.status, 0, r.stderr);
  assert.ok(!("launchMinutes" in r.input), JSON.stringify(r.input));
});

test("a launch_minutes that isn't an integer 1..600 is refused before anything is sent", () => {
  for (const bad of [0, 601, 1.5, "18", -5, null, true]) {
    const r = run(lab({ ...CLOUD, ".ctf/metadata.json": JSON.stringify({ ...META, launch_minutes: bad }) }));
    assert.notEqual(r.status, 0, JSON.stringify(bad));
    assert.match(r.stderr, /launch_minutes must be an integer 1\.\.600/, JSON.stringify(bad));
    assert.equal(r.input, null, "nothing may be published");
  }
});
