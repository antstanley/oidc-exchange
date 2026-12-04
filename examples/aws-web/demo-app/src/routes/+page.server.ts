import { env } from '$env/dynamic/public';
import { error } from '@sveltejs/kit';
import { AUTH_ENDPOINT } from '$lib/server/auth';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ setHeaders }) => {
  // Google copies this nonce into the ID token. The auth service accepts each
  // nonce once, and only for a few minutes, so the page must not be cached.
  setHeaders({ 'cache-control': 'no-store' });

  const response = await fetch(`${AUTH_ENDPOINT}/nonce`, { method: 'POST' }).catch((cause) => {
    console.error('Could not reach the auth service', cause);
    return null;
  });
  if (!response?.ok) {
    error(502, 'Could not start sign-in. Try again in a moment.');
  }
  const { nonce } = await response.json();

  return {
    googleClientId: env.PUBLIC_GOOGLE_CLIENT_ID || 'YOUR_GOOGLE_CLIENT_ID',
    nonce
  };
};
