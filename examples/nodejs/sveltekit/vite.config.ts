import adapter from '@sveltejs/adapter-node'
import { sveltekit } from '@sveltejs/kit/vite'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [
    sveltekit({
      adapter: adapter(),
      // In production, SvelteKit refuses form posts that have no Origin header, which is how
      // backends and mobile apps call /auth/token. src/hooks.server.ts checks the other paths.
      csrf: { trustedOrigins: ['*'] },
    }),
  ],
})
