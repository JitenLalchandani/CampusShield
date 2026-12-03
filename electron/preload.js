"use strict";

const { contextBridge } = require("electron");

// The main process passes a random per-launch token as a command-line argument. The page can read the
// token and the host platform, nothing else: contextIsolation is on and Node is not exposed.
const prefix = "--campusshield-app-token=";
const tokenArg = process.argv.find(item => item.startsWith(prefix));

contextBridge.exposeInMainWorld("campusshieldDesktop", {
  isDesktop: true,
  platform: process.platform,
  appToken: tokenArg ? tokenArg.slice(prefix.length) : ""
});
