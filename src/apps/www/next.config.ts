import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "export",
  reactStrictMode: true,
  transpilePackages: ["@cyberledger/ui", "@cyberledger/contracts"],
  allowedDevOrigins: ["*.trycloudflare.com"],
};

export default nextConfig;
