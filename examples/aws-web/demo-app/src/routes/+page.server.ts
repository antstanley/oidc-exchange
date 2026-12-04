import { AUTH_ENDPOINT } from '$app/env/private';
import { PUBLIC_GOOGLE_CLIENT_ID } from '$app/env/public';
import { error } from '@sveltejs/kit';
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
    googleClientId: PUBLIC_GOOGLE_CLIENT_ID,
    nonce
  };
};
