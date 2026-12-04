import type { NextConfig } from 'next'

const nextConfig: NextConfig = {
  // Load the native addon at run time. Next.js cannot bundle it.
  serverExternalPackages: ['@oidc-exchange/node'],
}

export default nextConfig
