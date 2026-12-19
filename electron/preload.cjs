const { contextBridge } = require('electron');

contextBridge.exposeInMainWorld('kunalshieldDesktop', {
  isDesktopApp: true,
  platform: process.platform,
});
