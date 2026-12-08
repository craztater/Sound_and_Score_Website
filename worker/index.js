// TAB Sound & Score Worker: serves the website files, and runs /api/* (sign-ups + Studio app data).
import { onRequest } from './api.js';

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      const path = url.pathname.slice(5).split('/').filter(Boolean).map(decodeURIComponent);
      return onRequest({ request, env, params: { path } });
    }
    return env.ASSETS.fetch(request);
  }
};
