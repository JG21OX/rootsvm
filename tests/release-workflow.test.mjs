// Node tests for the release workflow, changelog, and release verification notes.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repo = fileURLToPath(new URL("../", import.meta.url));
const read = (name) => fs.readFileSync(path.join(repo, name), "utf8");

function workspaceVersion() {
  const cargo = read("Cargo.toml");
  const section = cargo.split(/^\[workspace\.package\]\s*$/m)[1];
  assert.ok(section, "Cargo.toml has a [workspace.package] section");
  const match = section.split(/^\[/m)[0].match(/^version = "([^"]+)"$/m);
  assert.ok(match, "workspace version is set");
  return match[1];
}

function jobBlock(workflow, job) {
  const jobs = workflow.split(/^jobs:\s*$/m)[1];
  assert.ok(jobs, "workflow defines jobs");
  const start = jobs.search(new RegExp(`^  ${job}:\\s*$`, "m"));
  assert.ok(start >= 0, `job ${job} exists`);
  const rest = jobs.slice(start);
  const next = rest.slice(1).search(/^  [A-Za-z0-9_-]+:\s*$/m);
  return next >= 0 ? rest.slice(0, next + 1) : rest;
}

test("release workflow runs only on pushed v* tags with read-only default permissions", () => {
  const workflow = read(".github/workflows/release.yml");
  const trigger = workflow.split(/^permissions:/m)[0];
  assert.match(trigger, /^on:\n  push:\n    tags:\n      - "v\*"\n/m);
  assert.doesNotMatch(trigger, /workflow_dispatch|pull_request|branches/);
  assert.match(workflow, /^permissions:\n  contents: read$/m);
  const writes = workflow.match(/contents: write/g) ?? [];
  assert.equal(writes.length, 1);
  assert.match(jobBlock(workflow, "publish-release"), /permissions:\n      contents: write/);
  assert.doesNotMatch(jobBlock(workflow, "verify"), /contents: write/);
  assert.doesNotMatch(jobBlock(workflow, "build"), /contents: write/);
});

test("release verify job checks the tag against the workspace version and runs every check", () => {
  const verify = jobBlock(read(".github/workflows/release.yml"), "verify");
  assert.match(verify, /runs-on: ubuntu-latest/);
  assert.match(verify, /workspace\\.package/);
  assert.ok(verify.includes('"$GITHUB_REF_NAME" != "v$version"'));
  for (const command of [
    "sha256sum -c CHECKSUMS.sha256",
    "node --test tests/*.test.mjs",
    "cargo test --workspace --locked",
    "cargo clippy --workspace --all-targets --locked -- -D warnings",
  ]) {
    assert.ok(verify.includes(command), command);
  }
});

test("release build job packages the rootsvm CLI for Linux x86_64 and macOS arm64 and x86_64", () => {
  const build = jobBlock(read(".github/workflows/release.yml"), "build");
  assert.match(build, /needs: verify/);
  const cli = read("crates/rootsvm-cli/Cargo.toml");
  assert.match(cli, /\[\[bin\]\]\nname = "rootsvm"/);
  for (const entry of [
    "- platform: linux-x86_64\n            os: ubuntu-latest\n            targets: x86_64-unknown-linux-gnu\n            archives: linux-x86_64",
    "- platform: macos\n            os: macos-latest\n            targets: aarch64-apple-darwin x86_64-apple-darwin\n            archives: macos-arm64 macos-x86_64",
  ]) {
    assert.ok(build.includes(entry), entry);
  }
  assert.equal((build.match(/os: macos-latest/g) ?? []).length, 1);
  assert.equal((build.match(/^          - platform: /gm) ?? []).length, 2);
  assert.ok(build.includes("targets: ${{ matrix.targets }}"));
  assert.ok(build.includes('cargo build --release --locked -p rootsvm-cli --target "$target"'));
  assert.ok(build.includes('cp "target/${target}/release/rootsvm" "dist/$name/rootsvm"'));
  assert.ok(build.includes("cp LICENSE TRADEMARKS.md README.md"));
  assert.ok(build.includes('name="rootsvm-${tag}-${archives[$i]}"'));
  assert.ok(build.includes("actions/upload-artifact@v4"));
  assert.ok(build.includes("path: rootsvm-${{ github.ref_name }}-*.tar.gz"));
});

test("release publish job writes and checks SHA256SUMS.txt before creating the release", () => {
  const publish = jobBlock(read(".github/workflows/release.yml"), "publish-release");
  assert.match(publish, /needs: build/);
  assert.ok(publish.includes("actions/download-artifact@v4"));
  assert.ok(publish.includes("cp site/assets/rootsvm_wasm.wasm site/assets/vault_v1.so release/"));
  assert.match(publish, /sha256sum .* > SHA256SUMS\.txt/);
  assert.ok(publish.includes("sha256sum -c SHA256SUMS.txt"));
  assert.ok(publish.includes("CHANGELOG.md"));
  assert.match(publish, /gh release create "\$tag" release\/\* .*--verify-tag --title "RootSVM \$tag" --notes-file release-notes\.md --generate-notes/);
  assert.match(publish, /gh release create "\$tag" release\/\* .*--verify-tag --title "RootSVM \$tag" --generate-notes/);
});

test("CHANGELOG.md documents the workspace version and README explains release verification", () => {
  const version = workspaceVersion();
  const changelog = read("CHANGELOG.md");
  assert.match(changelog, /^# Changelog\n/);
  assert.match(changelog, new RegExp(`^## \\\[${version.replace(/\./g, "\\.")}\\] - \\d{4}-\\d{2}-\\d{2}$`, "m"));
  const readme = read("README.md");
  assert.match(readme, /^## Releases & Verification$/m);
  assert.ok(readme.includes("sha256sum -c -"));
  assert.ok(readme.includes("shasum -a 256 -c -"));
  assert.doesNotMatch(readme, /--ignore-missing/);
  assert.ok(readme.includes("https://github.com/JG21OX/rootsvm/releases"));
  assert.ok(readme.indexOf("## Releases & Verification") < readme.indexOf("## License"));
});
