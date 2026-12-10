"use strict";
// Safe verification preload for Key 2 behavioral equivalence checks.
// Blocks outbound network connections, logs side effects, and provides
// a minimal stand-in for `electron` when verifying Electron scripts under Node.
const Module = require("node:module");
const origLoad = Module._load;

const events = [];
function logEvent(kind, detail) {
  events.push({ kind, detail: String(detail).slice(0, 200) });
}

// Neutralize outbound network connects in verification sandbox
const net = require("node:net");
const origConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  logEvent("net.connect.blocked", JSON.stringify(args[0] || ""));
  process.nextTick(() => this.emit("error", new Error("SANDBOX_NET_BLOCKED")));
  return this;
};
void origConnect;

// Stand-in for `electron` module if target imports it
const mockElectron = {
  app: {
    isReady: () => true,
    whenReady: () => Promise.resolve(),
    on: (ev) => logEvent("electron.app.on", ev),
    quit: () => {},
    getPath: (k) => process.env.SANDBOX_TMP || ".",
    getVersion: () => "1.0.0",
  },
  ipcMain: {
    handle: (ch) => logEvent("electron.ipcMain.handle", ch),
    on: (ch) => logEvent("electron.ipcMain.on", ch),
  },
  ipcRenderer: {
    invoke: (ch) => {
      logEvent("electron.ipcRenderer.invoke", ch);
      return Promise.resolve(null);
    },
    send: (ch) => logEvent("electron.ipcRenderer.send", ch),
    on: (ch) => logEvent("electron.ipcRenderer.on", ch),
  },
  contextBridge: {
    exposeInMainWorld: (name) => logEvent("electron.contextBridge", name),
  },
  BrowserWindow: class MockBrowserWindow {
    constructor() {
      logEvent("electron.BrowserWindow", "new");
    }
    loadURL(u) {
      logEvent("electron.loadURL", u);
    }
    loadFile(f) {
      logEvent("electron.loadFile", f);
    }
  },
};

Module._load = function (request, parent, isMain) {
  if (request === "electron") return mockElectron;
  return origLoad.apply(this, arguments);
};

process.on("exit", () => {
  if (process.env.SANDBOX_EVENT_LOG) {
    try {
      require("node:fs").writeFileSync(
        process.env.SANDBOX_EVENT_LOG,
        JSON.stringify(events)
      );
    } catch {
      // ignore
    }
  }
});
