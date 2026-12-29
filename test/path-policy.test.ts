import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { checkToolAccess, createAccessPolicy } from "../path-policy.ts";

const base = fs.mkdtempSync(path.join(os.tmpdir(), "file-access-guard-"));
const workspace = path.join(base, "work space");
const allowedTmp = path.join(base, "tmp");
const goMod = path.join(base, "go", "mod");
const outside = path.join(base, "outside");

fs.mkdirSync(workspace, { recursive: true });
fs.mkdirSync(allowedTmp, { recursive: true });
fs.mkdirSync(goMod, { recursive: true });
fs.mkdirSync(outside, { recursive: true });
fs.writeFileSync(path.join(allowedTmp, "allowed.txt"), "ok");
fs.writeFileSync(path.join(outside, "secret.txt"), "secret");

test.after(() => {
  fs.rmSync(base, { recursive: true, force: true });
});

function makePolicy() {
  return createAccessPolicy({
    cwd: workspace,
    allowedDirectories: ["${workspace}", allowedTmp, goMod],
  });
}

test("allows configured directories and their descendants", () => {
  const policy = makePolicy();
  assert.equal(policy.checkPath(path.join(workspace, "src", "index.ts")), null);
  assert.equal(policy.checkPath(path.join(allowedTmp, "allowed.txt")), null);
  assert.equal(policy.checkPath(path.join(goMod, "github.com", "pkg")), null);
  assert.equal(policy.checkPath(path.join(allowedTmp, "nested", "new-file.txt")), null);
});

test("blocks paths outside allowed directories", () => {
  const policy = makePolicy();
  assert.match(policy.checkPath(path.join(outside, "secret.txt")) ?? "", /outside the allowed directories/);
  assert.match(policy.checkPath(path.join(workspace, "..", "outside", "secret.txt")) ?? "", /outside the allowed directories/);
  assert.match(policy.checkPath(path.join(base, "tmp-extra", "file.txt")) ?? "", /outside the allowed directories/);
  assert.match(policy.checkPath("C:/Windows/win.ini") ?? "", /outside the allowed directories/);
});

test("allows extra directories when configuration changes", () => {
  const policy = createAccessPolicy({
    cwd: workspace,
    allowedDirectories: ["${workspace}", outside],
  });
  assert.equal(policy.checkPath(path.join(outside, "secret.txt")), null);
});

test("expands environment variables in configured directories", () => {
  process.env.GUARD_TEST_DIR = allowedTmp;
  try {
    const policy = createAccessPolicy({
      cwd: workspace,
      allowedDirectories: ["${workspace}", "$GUARD_TEST_DIR"],
    });
    assert.equal(policy.checkPath(path.join(allowedTmp, "allowed.txt")), null);
    assert.match(policy.checkPath(path.join(outside, "secret.txt")) ?? "", /outside the allowed directories/);
  } finally {
    delete process.env.GUARD_TEST_DIR;
  }
});

test("rejects invalid paths", () => {
  const policy = makePolicy();
  assert.match(policy.checkPath("") ?? "", /empty or invalid/);
  assert.match(policy.checkPath("~other/secret.txt") ?? "", /outside the allowed directories/);
});

test("blocks a symlink that escapes an allowed directory when supported", (t) => {
  const link = path.join(allowedTmp, "escape");
  try {
    fs.symlinkSync(outside, link, "junction");
  } catch {
    t.skip("symlink creation is not permitted on this machine");
    return;
  }
  const policy = makePolicy();
  assert.match(policy.checkPath(path.join(link, "secret.txt")) ?? "", /outside the allowed directories/);
});

test("allows normal shell commands in the workspace", () => {
  const policy = makePolicy();
  for (const command of [
    "git status --short",
    "cat README.md",
    `cat "${path.join(allowedTmp, "allowed.txt")}"`,
    "echo ok > generated.txt",
    "cat src/index.ts | head -20",
    "pnpm test -- --run",
    "ls 2>/dev/null",
  ]) {
    assert.equal(policy.checkBash(command), null, command);
  }
});

test("blocks shell access outside allowed directories", () => {
  const policy = makePolicy();
  const secret = path.join(outside, "secret.txt");
  for (const command of [
    `cat "${secret}"`,
    `cat "${path.join(workspace, "..", "outside", "secret.txt")}"`,
    `echo leaked > "${secret}"`,
    "cat C:/Windows/win.ini",
    `cat "${allowedTmp}/../outside/secret.txt"`,
    "cat /etc/passwd",
    "cat --file=/etc/passwd",
    "cat file:///etc/passwd",
    "cd ..",
    "cd C:/Windows",
  ]) {
    assert.match(policy.checkBash(command) ?? "", /outside the allowed directories|not allowed/, command);
  }
});

test("blocks destructive rm -rf commands targeting root", () => {
  const policy = makePolicy();
  for (const command of [
    "rm -rf / ./tmp/",
    "rm -rf /*",
  ]) {
    assert.match(policy.checkBash(command) ?? "", /outside the allowed directories/, command);
  }
});

test("tracks directory changes inside an allowed directory", () => {
  const policy = makePolicy();
  assert.equal(policy.checkBash(`cd "${allowedTmp}" && cat allowed.txt`), null);
  assert.match(policy.checkBash(`cd "${allowedTmp}" && cat ../outside/secret.txt`) ?? "", /outside the allowed directories/);
  assert.match(policy.checkBash(`cd "${allowedTmp}" && cd ..`) ?? "", /outside the allowed directories/);
});

test("blocks shell expansion and nested commands that escape", () => {
  const policy = makePolicy();
  for (const command of [
    "cat $HOME/.ssh/id_rsa",
    "cat ${HOME}/.ssh/id_rsa",
    "cat %USERPROFILE%/.ssh/id_rsa",
    "cat $(printf secret)",
    "cat `printf secret`",
    'bash -c "cat /etc/passwd"',
    'cmd /c "type C:\\Windows\\win.ini"',
  ]) {
    assert.notEqual(policy.checkBash(command), null, command);
  }
});

test("resolves environment variable paths against the allowed directories", () => {
  const policy = makePolicy();
  for (const command of [
    "cat $HOME/.ssh/id_rsa",
    "cat ${HOME}/.ssh/id_rsa",
    "cat %USERPROFILE%/.ssh/id_rsa",
    "cd $HOME",
  ]) {
    assert.match(policy.checkBash(command) ?? "", /outside the allowed directories/, command);
  }

  const permissive = createAccessPolicy({
    cwd: workspace,
    allowedDirectories: ["${workspace}", allowedTmp, goMod, os.homedir()],
  });
  for (const command of [
    "cat $HOME/.ssh/id_rsa",
    "cat ${HOME}/.ssh/id_rsa",
    "cat %USERPROFILE%/.ssh/id_rsa",
    "cd $HOME && cat .ssh/id_rsa",
  ]) {
    assert.equal(permissive.checkBash(command), null, command);
  }

  process.env.GUARD_TEST_DIR = allowedTmp;
  try {
    assert.equal(policy.checkBash("cat $GUARD_TEST_DIR/allowed.txt"), null);
    assert.equal(policy.checkBash("cat ${GUARD_TEST_DIR}/allowed.txt"), null);
    assert.equal(policy.checkBash("cat %GUARD_TEST_DIR%/allowed.txt"), null);
    process.env.GUARD_TEST_DIR = outside;
    assert.match(policy.checkBash("cat $GUARD_TEST_DIR/secret.txt") ?? "", /outside the allowed directories/);
  } finally {
    delete process.env.GUARD_TEST_DIR;
  }
  assert.match(policy.checkBash("cat $GUARD_UNSET_VAR/secret.txt") ?? "", /unable to resolve environment variable/);
});

test("supports Git Bash drive paths on Windows", { skip: process.platform !== "win32" }, () => {
  const policy = makePolicy();
  const msysAllowed = allowedTmp.replace(/^([A-Za-z]):/, (_m, drive: string) => `/${drive.toLowerCase()}`).replaceAll("\\", "/");
  assert.equal(policy.checkBash(`cat "${msysAllowed}/allowed.txt"`), null);
  assert.match(policy.checkBash("cat /c/Windows/win.ini") ?? "", /outside the allowed directories/);
});

test("checks file tools, apply_patch, and pr.create paths", () => {
  const policy = makePolicy();
  const secret = path.join(outside, "secret.txt");

  assert.equal(
    checkToolAccess("read", { filePath: path.join(workspace, "README.md") }, policy),
    undefined,
  );
  assert.ok(checkToolAccess("read", { filePath: secret }, policy)?.block);
  assert.ok(checkToolAccess("write", { filePath: secret, content: "x" }, policy)?.block);
  assert.ok(checkToolAccess("edit", { filePath: secret, oldString: "a", newString: "b" }, policy)?.block);

  assert.equal(
    checkToolAccess("apply_patch", { filePaths: [path.join(workspace, "a.txt")], patch: "" }, policy),
    undefined,
  );
  assert.ok(
    checkToolAccess("apply_patch", { filePaths: [secret], patch: "" }, policy)?.block,
  );
  assert.ok(
    checkToolAccess(
      "apply_patch",
      {
        filePaths: [path.join(workspace, "a.txt")],
        patch: `*** Update File: ${path.join(workspace, "a.txt")}\n*** Move to: ${secret}`,
      },
      policy,
    )?.block,
  );

  assert.equal(checkToolAccess("pr.create", { title: "Test" }, policy), undefined);
  assert.equal(
    checkToolAccess("pr.create", { title: "Test", path: workspace }, policy),
    undefined,
  );
  assert.ok(checkToolAccess("pr.create", { title: "Test", path: outside }, policy)?.block);
});
