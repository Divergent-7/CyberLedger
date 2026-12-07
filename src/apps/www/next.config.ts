import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  transpilePackages: ["@cyberledger/ui", "@cyberledger/contracts"],
  allowedDevOrigins: ["*.trycloudflare.com"],
};

export default nextConfig;
