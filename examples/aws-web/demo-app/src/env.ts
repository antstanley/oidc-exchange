import { defineEnvVars } from '@sveltejs/kit/env';

export const variables = defineEnvVars({
  AUTH_ENDPOINT: {
    description: 'Base URL of the OIDC Exchange service',
    schema: (value) => value || 'http://localhost:8080/auth'
  },
  PUBLIC_GOOGLE_CLIENT_ID: {
    description: 'OAuth client ID from the Google Cloud console',
    public: true,
    schema: (value) => value || 'YOUR_GOOGLE_CLIENT_ID'
  }
});
