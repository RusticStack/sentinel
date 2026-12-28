import path from "node:path";
import type { NextConfig } from "next";

const root = path.join(import.meta.dirname, "..");

const config: NextConfig = {
  output: "standalone",
  outputFileTracingRoot: root,
  turbopack: { root },
  reactStrictMode: true,
  poweredByHeader: false,
  typedRoutes: true,
  // Every page is personal and carries a nonce, so nothing may be prerendered or kept in a shared cache.
  cacheComponents: false,
  images: { unoptimized: true },
  // It would write an AGENTS.md into the checkout.
  agentRules: false,
  experimental: { goRoutes: true, agentUpgrade: false },
  // In a deployment the reverse proxy makes this split; `next dev` stands alone.
  async rewrites() {
    if (process.env.NODE_ENV !== "development") return [];
    const controller = process.env.SENTINEL_API || "http://127.0.0.1:7080";
    return ["/api/v1/:path*", "/oauth/:path*", "/auth/github/:path*", "/.well-known/:path*", "/dl/:path*", "/mcp", "/device"].map((source) => ({
      source,
      destination: controller + source,
    }));
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()" },
          // Streamed pages must reach the browser as they are written, not when a proxy's buffer fills.
          { key: "X-Accel-Buffering", value: "no" },
        ],
      },
    ];
  },
};

export default config;
