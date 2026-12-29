"use strict";

const assert = require("node:assert/strict");
const { EventEmitter, once } = require("node:events");
const { mkdtempSync, readFileSync, rmdirSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const path = require("node:path");
const { it } = require("node:test");
const { setImmediate: settle } = require("node:timers/promises");
const { runInNewContext } = require("node:vm");
const { HAVEN_URL } = require("./security.cjs");

const main = readFileSync(path.join(__dirname, "main.cjs"), "utf8");
const signInArgument = "--haven-sign-in";

function desktop(t, { keepInTray, signIn = false, openAtLogin = signIn, startupEnabled = openAtLogin } = {}) {
  const directory = mkdtempSync(path.join(tmpdir(), "haven-tray-test-"));
  const preferences = path.join(directory, "desktop-preferences.json");
  t.after(() => {
    rmSync(preferences, { force: true });
    rmdirSync(directory);
  });
  if (keepInTray !== undefined) writeFileSync(preferences, JSON.stringify({ keepInTray }));

  const windows = [];
  const trays = [];
  const loginChanges = [];
  const errors = [];
  const failures = [];
  const responses = [];
  const delays = [];
  let cacheClears = 0;
  const { promise: ready, resolve } = Promise.withResolvers();
  let appReady = false;
  let menu;
  let quits = 0;
  const app = Object.assign(new EventEmitter(), {
    enableSandbox() {},
    setAppUserModelId() {},
    isPackaged: true,
    requestSingleInstanceLock: () => true,
    getPath: () => directory,
    isReady: () => appReady,
    whenReady: () => ready,
    getLoginItemSettings: () => ({
      openAtLogin,
      launchItems: openAtLogin ? [{ name: "com.adamwentworth.haven", scope: "user", enabled: startupEnabled }] : [],
    }),
    setLoginItemSettings(options) {
      loginChanges.push(options);
      openAtLogin = options.openAtLogin;
      startupEnabled = options.openAtLogin;
    },
    quit() {
      quits++;
      app.emit("before-quit");
      app.emit("will-quit");
    },
  });
  const noop = () => {};
  class Window extends EventEmitter {
    constructor() {
      super();
      this.webContents = Object.assign(new EventEmitter(), {
        getUserAgent: () => "Test",
        setUserAgent: noop,
        setWindowOpenHandler: noop,
      });
      this.minimized = false;
      this.visible = false;
      this.focuses = 0;
      this.closed = false;
      this.loads = [];
      windows.push(this);
    }

    async loadURL(url) {
      this.loads.push(url);
      if (failures.length) throw Object.assign(new Error("private connection details"), { code: failures.shift() });
    }
    show() { this.visible = true; }
    focus() { this.focuses++; }
    isMinimized() { return this.minimized; }
    isDestroyed() { return this.closed; }
    restore() { this.minimized = false; }
    close() {
      this.emit("close");
      this.destroy();
    }

    destroy() {
      this.closed = true;
      this.emit("closed");
      if (windows.every(window => window.closed)) app.emit("window-all-closed");
    }
  }
  class Tray extends EventEmitter {
    constructor() {
      super();
      this.destroyed = false;
      trays.push(this);
    }

    setToolTip() {}
    setContextMenu(items) { this.menu = items; }
    destroy() { this.destroyed = true; }
  }
  const electron = {
    app,
    Tray,
    BrowserWindow: Window,
    dialog: {
      showErrorBox: (_title, message) => assert.fail(message),
      showMessageBox: async (_window, options) => {
        errors.push(options);
        return { response: responses.shift() ?? options.cancelId };
      },
    },
    Menu: {
      buildFromTemplate: items => items,
      setApplicationMenu: items => { menu = items; },
    },
    session: {
      fromPartition: () => Object.assign(new EventEmitter(), {
        setPermissionCheckHandler: noop,
        setPermissionRequestHandler: noop,
        clearHostResolverCache: async () => { cacheClears++; },
      }),
    },
  };
  runInNewContext(main, {
    require(id) {
      if (id === "electron") return electron;
      if (id === "node:timers/promises") return {
        setTimeout(ms) {
          const pending = Promise.withResolvers();
          delays.push({ ms, resume: pending.resolve });
          return pending.promise;
        },
      };
      return require(id);
    },
    __dirname,
    module: { exports: {} },
    process: {
      argv: signIn ? ["HAVEN.exe", signInArgument] : ["HAVEN.exe"],
      execPath: "C:/Apps/HAVEN.exe",
      platform: "win32",
    },
  });

  return {
    windows,
    trays,
    loginChanges,
    errors,
    failures,
    responses,
    delays,
    cacheClears: () => cacheClears,
    preferences,
    quits: () => quits,
    option: label => menu[0].submenu.find(item => item.label === label),
    reopen: (...args) => app.emit("second-instance", {}, ["HAVEN.exe", ...args]),
    async start() {
      appReady = true;
      resolve();
      await ready;
    },
  };
}

function toggle(item) {
  item.checked = !item.checked;
  item.click(item);
}

it("starts with a dashboard and quits on close when tray access is disabled", async t => {
  const app = desktop(t);
  await app.start();
  assert.equal(app.option("Keep Haven in the tray").checked, false);
  assert.equal(app.option("Launch at sign-in").checked, false);
  assert.equal(app.trays.length, 0);
  assert.equal(app.windows.length, 1);
  assert.equal(app.loginChanges.length, 0);
  app.windows[0].close();
  assert.equal(app.quits(), 1);
});

it("keeps the tray while closing the renderer and reopens a single dashboard", async t => {
  const app = desktop(t);
  await app.start();
  toggle(app.option("Keep Haven in the tray"));
  const [tray] = app.trays;
  assert.deepEqual(Array.from(tray.menu, item => item.label), ["Open Haven", "Quit Haven"]);
  assert.deepEqual(JSON.parse(readFileSync(app.preferences, "utf8")), { keepInTray: true });
  assert.equal(app.loginChanges.length, 0);

  app.windows[0].close();
  assert.equal(app.quits(), 0);
  app.reopen();
  assert.equal(app.windows.length, 2);
  app.windows[1].emit("ready-to-show");
  await settle();
  app.windows[1].minimized = true;
  app.reopen();
  assert.equal(app.windows.length, 2);
  assert.equal(app.windows[1].minimized, false);
  assert.equal(app.windows[1].focuses, 1);

  app.windows[1].close();
  tray.emit("double-click");
  assert.equal(app.windows.length, 3);
  app.windows[2].close();
  tray.menu[0].click();
  assert.equal(app.windows.length, 4);
  tray.menu[1].click();
  assert.equal(app.quits(), 1);
  assert.equal(tray.destroyed, true);
});

it("reopens once after a dashboard that is still closing, then waits for the first paint", async t => {
  const app = desktop(t, { keepInTray: true });
  await app.start();
  const [first] = app.windows;
  first.emit("ready-to-show");
  first.emit("close");
  for (let i = 0; i < 2; i++) app.trays[0].emit("double-click");
  assert.equal(first.focuses, 0);
  assert.equal(app.windows.length, 1);
  first.destroy();
  assert.equal(app.windows.length, 2);

  const replacement = app.windows[1];
  app.reopen();
  assert.equal(replacement.visible, false);
  replacement.emit("ready-to-show");
  await settle();
  assert.equal(replacement.visible, true);
});

it("recovers a transient network change on tray open without showing an error page", async t => {
  const app = desktop(t, { keepInTray: true, signIn: true });
  await app.start();
  app.failures.push("ERR_NETWORK_CHANGED");
  app.trays[0].emit("double-click");
  const [window] = app.windows;
  window.emit("ready-to-show");
  await settle();
  app.reopen();
  assert.equal(window.visible, false);
  assert.equal(app.delays.length, 1);
  assert.equal(app.delays[0].ms, 750);
  app.delays[0].resume();
  await settle();
  assert.deepEqual(window.loads, [HAVEN_URL, HAVEN_URL]);
  assert.equal(app.windows.length, 1);
  assert.equal(window.visible, true);
  assert.equal(app.cacheClears(), 0);
  assert.equal(app.errors.length, 0);
});

it("refreshes DNS, retries once, then offers a manual retry in the same window", async t => {
  const app = desktop(t, { keepInTray: true });
  app.failures.push("ERR_NAME_NOT_RESOLVED", "ERR_NAME_NOT_RESOLVED");
  app.responses.push(0);
  await app.start();
  await settle();
  app.delays[0].resume();
  await settle();
  assert.equal(app.cacheClears(), 2);
  assert.equal(app.delays.length, 1);
  assert.equal(app.errors.length, 1);
  assert.deepEqual(Array.from(app.errors[0].buttons), ["Retry", "Close"]);
  assert.match(app.errors[0].detail, /DNS.*ERR_NAME_NOT_RESOLVED/s);
  assert.doesNotMatch(app.errors[0].detail, /private connection details/);
  const [window] = app.windows;
  assert.deepEqual(window.loads, [HAVEN_URL, HAVEN_URL, HAVEN_URL]);
  assert.equal(window.visible, false);
  window.emit("ready-to-show");
  await settle();
  assert.equal(window.visible, true);
  assert.equal(app.windows.length, 1);
});

it("reports a certificate failure immediately and leaves the tray usable after Close", async t => {
  const app = desktop(t, { keepInTray: true });
  app.failures.push("ERR_CERT_AUTHORITY_INVALID");
  await app.start();
  await settle();
  assert.equal(app.delays.length, 0);
  assert.equal(app.cacheClears(), 0);
  assert.equal(app.errors.length, 1);
  assert.match(app.errors[0].detail, /certificate.*ERR_CERT_AUTHORITY_INVALID/s);
  assert.equal(app.windows[0].closed, true);
  app.trays[0].menu[0].click();
  assert.equal(app.windows.length, 2);
});

it("does not retry a stale window after close, renderer replacement or quit", async t => {
  for (const action of ["close", "replace", "quit"]) {
    const app = desktop(t, { keepInTray: true });
    app.failures.push("ERR_NAME_NOT_RESOLVED");
    await app.start();
    await settle();
    const [window] = app.windows;
    if (action === "close") window.close();
    if (action === "replace") window.webContents.emit("render-process-gone", {}, { reason: "crashed", exitCode: 1 });
    if (action === "quit") app.trays[0].menu[1].click();
    app.delays[0].resume();
    await settle();
    assert.deepEqual(window.loads, [HAVEN_URL]);
    assert.equal(app.cacheClears(), 0);
    assert.equal(app.errors.length, 0);
  }
});

it("replaces a failed renderer once and allows reopening from the tray if recovery fails", async t => {
  const app = desktop(t, { keepInTray: true });
  await app.start();
  const [first] = app.windows;
  const crash = { reason: "crashed", exitCode: 1 };
  first.webContents.emit("render-process-gone", {}, crash);
  assert.equal(first.closed, true);
  assert.equal(app.windows.length, 2);

  const replacement = app.windows[1];
  const closed = once(replacement, "closed");
  replacement.webContents.emit("render-process-gone", {}, crash);
  await closed;
  assert.equal(replacement.closed, true);
  assert.equal(app.errors.length, 1);
  assert.equal(app.windows.length, 2);
  assert.equal(app.quits(), 0);
  app.trays[0].emit("double-click");
  assert.equal(app.windows.length, 3);
});

it("removes the tray and restores ordinary close behavior when turned off", async t => {
  const app = desktop(t, { keepInTray: true });
  await app.start();
  toggle(app.option("Keep Haven in the tray"));
  assert.equal(app.trays[0].destroyed, true);
  assert.deepEqual(JSON.parse(readFileSync(app.preferences, "utf8")), { keepInTray: false });
  app.windows[0].close();
  assert.equal(app.quits(), 1);
});

it("keeps the sign-in choice independent and starts tray-only when both are enabled", async t => {
  const app = desktop(t, { keepInTray: true, signIn: true });
  await app.start();
  assert.equal(app.windows.length, 0);
  assert.equal(app.trays.length, 1);
  app.reopen(signInArgument);
  assert.equal(app.windows.length, 0);
  app.reopen();
  assert.equal(app.windows.length, 1);

  toggle(app.option("Launch at sign-in"));
  assert.equal(app.loginChanges[0].openAtLogin, false);
  assert.equal(app.loginChanges[0].path, "C:/Apps/HAVEN.exe");
  assert.deepEqual(Array.from(app.loginChanges[0].args), [signInArgument]);
  assert.equal(app.loginChanges[0].name, "com.adamwentworth.haven");
  assert.equal(app.option("Keep Haven in the tray").checked, true);
});

it("honors a taskbar open request received during tray-only startup", async t => {
  const app = desktop(t, { keepInTray: true, signIn: true });
  app.reopen();
  await app.start();
  assert.equal(app.windows.length, 1);
});

it("reflects a disabled Windows startup entry and allows an explicit re-enable", async t => {
  const app = desktop(t, { openAtLogin: true, startupEnabled: false });
  await app.start();
  assert.equal(app.option("Launch at sign-in").checked, false);
  toggle(app.option("Launch at sign-in"));
  assert.equal(app.loginChanges[0].openAtLogin, true);
  assert.equal(app.option("Launch at sign-in").checked, true);
  assert.equal(app.option("Keep Haven in the tray").checked, false);
});
