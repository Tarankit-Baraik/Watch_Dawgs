// The browser only talks to this Next.js server; it proxies /api and /health to FastAPI, so the API
// needs no CORS and stays on 127.0.0.1. API_BASE_URL is server-side only (never NEXT_PUBLIC_*).
const api = process.env.API_BASE_URL || "http://127.0.0.1:8000";

/** @type {import('next').NextConfig} */
export default {
  // Investigations wait on the Gemini free tier (seen: 2 s to >60 s per attempt, up to 2 attempts plus
  // retries). The default ~30 s proxy timeout cut them off.
  experimental: { proxyTimeout: 240_000 },
  async rewrites() {
    return [
      { source: "/api/:path*", destination: `${api}/api/:path*` },
      { source: "/health", destination: `${api}/health` },
    ];
  },
};
