import { handleVerify } from './verify.js';
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/api/verify') return handleVerify(request, env);
    return env.ASSETS.fetch(request);
  },
};
