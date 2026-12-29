"use strict";

const { app, BrowserWindow, dialog, Menu, session, Tray } = require("electron");
const { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } = require("node:fs");
const path = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");
const { DESKTOP_VERSION, HAVEN_URL, desktopUserAgent, isHavenUrl } = require("./security.cjs");

const PARTITION = "persist:haven";
const APPLICATION_ID = "com.adamwentworth.haven";
const ICON_PATH = path.join(__dirname, "build", "icon.ico");
const IS_WINDOWS = process.platform === "win32";
const SIGN_IN_ARGUMENT = "--haven-sign-in";
const LOGIN_ITEM = { path: process.execPath, args: [SIGN_IN_ARGUMENT] };
const DNS_ERRORS = new Set(["ERR_NAME_NOT_RESOLVED", "ERR_NAME_RESOLUTION_FAILED", "ERR_DNS_TIMED_OUT"]);
const TRANSIENT_ERRORS = new Set([
  ...DNS_ERRORS, "ERR_NETWORK_CHANGED", "ERR_INTERNET_DISCONNECTED", "ERR_ADDRESS_UNREACHABLE",
  "ERR_CONNECTION_CLOSED", "ERR_CONNECTION_RESET", "ERR_CONNECTION_REFUSED", "ERR_CONNECTION_ABORTED",
  "ERR_CONNECTION_TIMED_OUT", "ERR_TIMED_OUT",
]);
let dashboard = null;
let tray = null;
let openWhenReady = false;
let quitting = false;
let sessionConfigured = false;
let notificationPermissionGranted = false;

app.enableSandbox();
if (IS_WINDOWS) app.setAppUserModelId(APPLICATION_ID);

function openDashboard() {
  if (quitting) return;
  if (!app.isReady()) {
    openWhenReady = true;
    return;
  }
  if (!dashboard) {
    createWindow();
    return;
  }
  if (dashboard.closing) {
    dashboard.reopen = true;
    return;
  }
  if (!dashboard.ready) return;
  const { window } = dashboard;
  if (window.isMinimized()) window.restore();
  window.show();
  window.focus();
}

function createTray() {
  const icon = new Tray(ICON_PATH);
  try {
    icon.setToolTip("Haven");
    icon.on("double-click", openDashboard);
    icon.setContextMenu(Menu.buildFromTemplate([
      { label: "Open Haven", click: openDashboard },
      { label: "Quit Haven", click: () => app.quit() },
    ]));
  } catch (error) {
    icon.destroy();
    throw error;
  }
  return icon;
}

function trayPreferenceEnabled() {
  try {
    return JSON.parse(readFileSync(path.join(app.getPath("userData"), "desktop-preferences.json"), "utf8"))?.keepInTray === true;
  } catch {
    return false;
  }
}

function saveTrayPreference(keepInTray) {
  const directory = app.getPath("userData");
  const preferences = path.join(directory, "desktop-preferences.json");
  const temporary = preferences + ".tmp";
  mkdirSync(directory, { recursive: true });
  try {
    writeFileSync(temporary, JSON.stringify({ keepInTray }) + "\n", { mode: 0o600 });
    renameSync(temporary, preferences);
  } finally {
    rmSync(temporary, { force: true });
  }
}

function toggleTrayPreference(item) {
  let nextTray = null;
  try {
    if (item.checked) nextTray = createTray();
    saveTrayPreference(item.checked);
  } catch {
    nextTray?.destroy();
    item.checked = Boolean(tray);
    dialog.showErrorBox("Haven", "The system tray setting could not be saved.");
    return;
  }
  tray?.destroy();
  tray = nextTray;
}

function launchAtSignInEnabled() {
  const settings = app.getLoginItemSettings(LOGIN_ITEM);
  return settings.openAtLogin && settings.launchItems.some(item => (
    item.name === APPLICATION_ID && item.scope === "user" && item.enabled
  ));
}

function toggleLaunchAtSignIn(item) {
  const enabled = item.checked;
  try {
    app.setLoginItemSettings({ ...LOGIN_ITEM, name: APPLICATION_ID, openAtLogin: enabled });
    item.checked = launchAtSignInEnabled();
    if (item.checked === enabled) return;
  } catch {
    item.checked = !enabled;
  }
  dialog.showErrorBox("Haven", "Windows could not save the sign-in setting.");
}

function setDesktopMenu() {
  if (!IS_WINDOWS) {
    Menu.setApplicationMenu(null);
    return;
  }
  const settings = [
    { label: "Keep Haven in the tray", type: "checkbox", checked: Boolean(tray), click: toggleTrayPreference },
  ];
  if (app.isPackaged) {
    settings.push({
      label: "Launch at sign-in",
      type: "checkbox",
      checked: launchAtSignInEnabled(),
      click: toggleLaunchAtSignIn,
    });
  }
  settings.push({ type: "separator" }, { label: "Quit Haven", click: () => app.quit() });
  Menu.setApplicationMenu(Menu.buildFromTemplate([{ label: "&Haven", submenu: settings }]));
}

function secureSession(appSession) {
  if (sessionConfigured) return;
  sessionConfigured = true;

  appSession.setPermissionCheckHandler((_webContents, permission, requestingOrigin) => (
    notificationPermissionGranted && permission === "notifications" && isHavenUrl(requestingOrigin)
  ));

  appSession.setPermissionRequestHandler(async (webContents, permission, callback, details) => {
    const requestingUrl = details.requestingUrl || webContents.getURL();
    if (permission !== "notifications" || !isHavenUrl(requestingUrl)) {
      callback(false);
      return;
    }
    try {
      const parent = BrowserWindow.fromWebContents(webContents) || undefined;
      const result = await dialog.showMessageBox(parent, {
        type: "question",
        title: "Enable HAVEN alerts?",
        message: "Allow this HAVEN desktop app to show security-review notifications?",
        detail: "Notifications contain only the device label, severity, and a prompt to open HAVEN—not finding details.",
        buttons: ["Allow", "Not now"],
        defaultId: 0,
        cancelId: 1,
        noLink: true,
      });
      notificationPermissionGranted = result.response === 0;
      callback(notificationPermissionGranted);
    } catch {
      callback(false);
    }
  });

  appSession.on("will-download", (event) => event.preventDefault());
  appSession.on("select-webauthn-account", async (_event, details, callback) => {
    let credentialId = null;
    try {
      if (details.accounts.length === 1) {
        credentialId = details.accounts[0].credentialId;
      } else if (details.accounts.length > 1) {
        const labels = details.accounts.map((account, index) => account.displayName || account.name || `Passkey ${index + 1}`);
        const result = await dialog.showMessageBox(dashboard?.window, {
          type: "question",
          title: "Choose a HAVEN passkey",
          message: "Which passkey should HAVEN use?",
          buttons: [...labels, "Cancel"],
          defaultId: 0,
          cancelId: labels.length,
          noLink: true,
        });
        if (result.response < details.accounts.length) credentialId = details.accounts[result.response].credentialId;
      }
    } finally {
      callback(credentialId);
    }
  });
}

function createWindow(retryRenderer = true) {
  const appSession = session.fromPartition(PARTITION, { cache: true });
  secureSession(appSession);

  const window = new BrowserWindow({
    title: "HAVEN",
    width: 1280,
    height: 820,
    minWidth: 840,
    minHeight: 620,
    show: false,
    autoHideMenuBar: !IS_WINDOWS,
    backgroundColor: "#08100d",
    icon: ICON_PATH,
    webPreferences: {
      partition: PARTITION,
      nodeIntegration: false,
      nodeIntegrationInWorker: false,
      nodeIntegrationInSubFrames: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      experimentalFeatures: false,
      webviewTag: false,
      devTools: false,
      navigateOnDragDrop: false,
      safeDialogs: true,
      spellcheck: false,
    },
  });
  const state = { window, ready: false, closing: false, reopen: false };
  dashboard = state;
  let showingError = false;

  function active() {
    return !quitting && dashboard === state && !state.closing && !window.isDestroyed();
  }

  async function showFailure(message, detail, offerRetry = false) {
    if (!active() || showingError) return false;
    showingError = true;
    const result = await dialog.showMessageBox(window, {
      type: "error",
      title: "HAVEN is unavailable",
      message,
      detail,
      buttons: offerRetry ? ["Retry", "Close"] : ["Close"],
      cancelId: offerRetry ? 1 : 0,
    }).catch(() => {});
    if (!active()) return false;
    if (offerRetry && result?.response === 0) {
      showingError = false;
      return true;
    }
    window.close();
    return false;
  }

  window.webContents.setUserAgent(desktopUserAgent(window.webContents.getUserAgent()));
  window.webContents.on("will-navigate", (event, navigationUrl) => {
    if (!isHavenUrl(navigationUrl)) event.preventDefault();
  });
  window.webContents.on("will-redirect", (event, navigationUrl) => {
    if (!isHavenUrl(navigationUrl)) event.preventDefault();
  });
  window.webContents.on("will-attach-webview", (event) => event.preventDefault());
  window.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  const firstPaint = new Promise(resolve => window.once("ready-to-show", resolve));
  window.on("close", () => {
    state.closing = true;
  });
  window.webContents.on("will-prevent-unload", () => {
    if (!state.closing) return;
    state.closing = false;
    quitting = false;
    if (state.reopen) {
      state.reopen = false;
      openDashboard();
    }
  });
  window.once("closed", () => {
    if (dashboard !== state) return;
    dashboard = null;
    if (state.reopen) openDashboard();
  });
  window.webContents.on("render-process-gone", (_event, { reason, exitCode }) => {
    if (quitting || dashboard !== state || state.closing || reason === "clean-exit") return;
    console.warn(`HAVEN dashboard renderer exited: ${reason} (${exitCode})`);
    if (retryRenderer) {
      createWindow(false);
      window.destroy();
      return;
    }
    void showFailure("The HAVEN dashboard stopped responding.", "Open HAVEN again to retry.");
  });

  async function loadDashboard() {
    let retried = false;
    while (active() && !showingError) {
      try {
        await window.loadURL(HAVEN_URL);
      } catch (error) {
        if (!active() || showingError) return;
        const code = error?.code;
        const dns = DNS_ERRORS.has(code);
        if (!retried && TRANSIENT_ERRORS.has(code)) {
          retried = true;
          await delay(750);
        } else {
          let detail = "Check that you can reach the hub on your home network or through your VPN.";
          if (dns) {
            detail = "The hub name could not be resolved. Check your home network DNS and VPN settings.";
          } else if (/^ERR_(CERT_|SSL_|TLS_)/.test(code)) {
            detail = "HAVEN could not establish a secure connection. Check the hub certificate and your device clock.";
          }
          if (/^ERR_[A-Z0-9_]{1,64}$/.test(code)) detail += `\n\n${code}`;
          const retry = await showFailure("The HAVEN hub could not be reached.", detail, true);
          if (!retry) return;
        }
        if (dns && active()) await appSession.clearHostResolverCache().catch(() => {});
        continue;
      }
      await firstPaint;
      if (active() && !showingError) {
        state.ready = true;
        window.show();
      }
      return;
    }
  }

  void loadDashboard();
}

const hasSingleInstanceLock = app.requestSingleInstanceLock();
if (!hasSingleInstanceLock) {
  app.quit();
} else {
  app.on("second-instance", (_event, argv) => {
    if (!argv.includes(SIGN_IN_ARGUMENT)) openDashboard();
  });

  app.whenReady().then(() => {
    if (IS_WINDOWS && trayPreferenceEnabled()) {
      try {
        tray = createTray();
      } catch {
        dialog.showErrorBox("Haven", "The system tray could not be opened.");
      }
    }
    setDesktopMenu();
    if (!tray || openWhenReady || !process.argv.includes(SIGN_IN_ARGUMENT)) openDashboard();
  });

  app.on("activate", openDashboard);
  app.on("window-all-closed", () => {
    if (!tray) app.quit();
  });
  app.on("before-quit", () => {
    quitting = true;
  });
  app.on("will-quit", () => {
    tray?.destroy();
    tray = null;
  });
}

module.exports = { APPLICATION_ID, DESKTOP_VERSION, PARTITION };
