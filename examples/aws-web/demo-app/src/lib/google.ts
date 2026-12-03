let loading: Promise<void> | undefined;

/** Load Google's sign-in script once, resolving when `google` is available. */
export function loadGoogleSignIn(): Promise<void> {
  loading ??= new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = 'https://accounts.google.com/gsi/client';
    script.onload = () => resolve();
    script.onerror = () => {
      loading = undefined;
      reject(new Error('Google Sign-In did not load'));
    };
    document.head.append(script);
  });
  return loading;
}
