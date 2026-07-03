/** @type {import('next').NextConfig} */
const nextConfig = {
  // ethers v6 is ESM-only; Next.js handles this automatically in v14
  // but we mark it for transpilation to be safe
  transpilePackages: [],
};

module.exports = nextConfig;
