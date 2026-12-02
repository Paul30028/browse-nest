import type { BrowseNestBridgeApi } from '../electron/preload.ts';

declare global {
  interface Window {
    browseNest: BrowseNestBridgeApi;
  }
}

export {};
