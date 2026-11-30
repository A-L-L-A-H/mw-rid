import '@moonwitness/ui/styles.css';
import React from 'react';
import { createRoot } from 'react-dom/client';

function IdentityApp(): React.JSX.Element {
  return (
    <main className="mw-ui-shell" data-testid="rid-app">
      <h1>MoonWitness Identity</h1>
      <p>Sign in or set up your identity provider.</p>
    </main>
  );
}

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(<IdentityApp />);
}