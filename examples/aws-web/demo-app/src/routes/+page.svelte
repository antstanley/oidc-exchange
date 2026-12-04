<script lang="ts">
  import { goto } from '$app/navigation';
  import { exchangeToken } from '#lib/auth.ts';
  import { loadGoogleSignIn } from '#lib/google.ts';

  let { data } = $props();
  let buttonContainer: HTMLElement;
  let loadFailed = $state(false);

  $effect(() => {
    const { googleClientId, nonce } = data;
    loadGoogleSignIn().then(
      () => {
        if (!buttonContainer) return; // The user left the page first.
        google.accounts.id.initialize({
          client_id: googleClientId,
          nonce,
          callback: handleCredentialResponse
        });
        google.accounts.id.renderButton(buttonContainer, {
          theme: 'outline',
          size: 'large',
          width: 300
        });
      },
      () => (loadFailed = true)
    );
  });

  async function handleCredentialResponse(response: { credential: string }) {
    const result = await exchangeToken(response.credential);
    if (result.ok) {
      goto('/authenticated');
    } else {
      goto('/denied');
    }
  }
</script>

<h1>OIDC Exchange Demo</h1>
<p>Sign in to test the OIDC token exchange service.</p>

<div bind:this={buttonContainer}></div>

{#if loadFailed}
  <p>Google Sign-In did not load. Check your connection and reload the page.</p>
{/if}

<noscript>JavaScript is required for Google Sign-In.</noscript>
