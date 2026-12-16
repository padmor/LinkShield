import type { NextConfig } from "next";

// Keep the backend origin configurable while proxying browser requests same-origin.
const backendApiUrl = process.env.LINKSHIELD_API_URL ?? "http://127.0.0.1:8000";

const nextConfig: NextConfig = {
  async rewrites() {
    return [
      {
        source: "/api/linkshield/:path*",
        destination: `${backendApiUrl}/:path*`,
      },
    ];
  },
};

export default nextConfig;
