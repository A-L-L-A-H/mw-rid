import '@moonwitness/ui/styles.css';
import './styles.css';
import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Alert, AlertDescription, AlertTitle, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Field, Input } from '@moonwitness/ui';

type PageKind = 'setup' | 'login' | 'how-to';

function currentPage(): PageKind {
  const path = window.location.pathname;
  if (path.startsWith('/setup')) return 'setup';
  if (path.startsWith('/how-to')) return 'how-to';
  return 'login';
}

function SetupPage(): React.JSX.Element {
  const [setupSecret, setSetupSecret] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [email, setEmail] = useState('');
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const response = await fetch('/api/bootstrap', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ setupSecret, username, password, email: email || undefined }),
      });
      if (response.ok) {
        setDone(true);
      } else {
        const body = (await response.json().catch(() => null)) as { message?: string } | null;
        setError(body?.message ?? `Bootstrap failed (${response.status}).`);
      }
    } catch {
      setError('Network error while calling /api/bootstrap.');
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <Card data-testid="rid-card">
        <CardHeader>
          <CardTitle>Owner created</CardTitle>
          <CardDescription>Platform Owner is configured. You can close this page.</CardDescription>
        </CardHeader>
        <CardContent>
          <Alert variant="success">
            <AlertTitle>Bootstrap complete</AlertTitle>
            <AlertDescription>Sign in at /login to start an OIDC flow.</AlertDescription>
          </Alert>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card data-testid="rid-card">
      <CardHeader>
        <CardTitle>Set up your identity provider</CardTitle>
        <CardDescription>One-time bootstrap of the Platform Owner account.</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit}>
          <Field htmlFor="setupSecret" label="Setup secret" required>
            <Input id="setupSecret" name="setupSecret" type="password" value={setupSecret}
              onChange={(e) => setSetupSecret(e.target.value)} autoComplete="off" />
          </Field>
          <Field htmlFor="username" label="Owner username" required>
            <Input id="username" name="username" value={username}
              onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
          </Field>
          <Field htmlFor="email" label="Email (optional)">
            <Input id="email" name="email" type="email" value={email}
              onChange={(e) => setEmail(e.target.value)} autoComplete="email" />
          </Field>
          <Field htmlFor="password" label="Password" description="Minimum 8 characters." required>
            <Input id="password" name="password" type="password" value={password}
              onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" />
          </Field>
          {error ? (
            <Alert variant="destructive" className="mw-rid-alert">
              <AlertTitle>Bootstrap failed</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          <Button type="submit" disabled={busy} loading={busy}>Create owner</Button>
        </form>
      </CardContent>
    </Card>
  );
}

function LoginPage(): React.JSX.Element {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    const uid = new URLSearchParams(window.location.search).get('uid') ?? '';
    try {
      const response = await fetch(`/interaction/${encodeURIComponent(uid)}/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      if (response.ok) {
        const body = (await response.json()) as { redirectTo?: string };
        window.location.href = body.redirectTo ?? `/auth/${encodeURIComponent(uid)}`;
        return;
      }
      const body = (await response.json().catch(() => null)) as { error_description?: string; message?: string } | null;
      setError(body?.error_description ?? body?.message ?? `Sign in failed (${response.status}).`);
    } catch {
      setError('Network error during sign in.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card data-testid="rid-card">
      <CardHeader>
        <CardTitle>Sign in</CardTitle>
        <CardDescription>MoonWitness Identity — RID</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit}>
          <Field htmlFor="username" label="Username" required>
            <Input id="username" name="username" value={username}
              onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
          </Field>
          <Field htmlFor="password" label="Password" required>
            <Input id="password" name="password" type="password" value={password}
              onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
          </Field>
          {error ? (
            <Alert variant="destructive" className="mw-rid-alert">
              <AlertTitle>Sign in failed</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          <Button type="submit" disabled={busy} loading={busy}>Sign in</Button>
        </form>
      </CardContent>
    </Card>
  );
}

function CodeBlock({ children }: { children: string }) {
  return <pre className="mw-rid-code"><code>{children}</code></pre>;
}

function HowToPage(): React.JSX.Element {
  return (
    <div className="mw-rid-docs">
      <Card data-testid="rid-card">
        <CardHeader>
          <CardTitle>Integrate your app with mw-rid</CardTitle>
          <CardDescription>
            Guide for wiring a client (e.g. the-subject) to MoonWitness Identity via OIDC Authorization Code + PKCE.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <ol className="mw-rid-steps">
            <li>
              <strong>Register an OAuth client</strong> — ask the mw-rid admin to create a client, or use the admin API:
              <CodeBlock>{`curl -X POST https://<mw-rid-host>/api/admin/clients \\
  -H "authorization: Bearer $MW_RID_ADMIN_SECRET" \\
  -H "content-type: application/json" \\
  -d '{
    "client_name": "the-subject",
    "redirect_uris": ["https://the-subject.example/auth/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile email urn:moonwitness:api"
  }'`}</CodeBlock>
            </li>
            <li>
              <strong>Configure your app environment</strong>:
              <CodeBlock>{`MW_RID_ISSUER=https://<mw-rid-host>
MW_RID_CLIENT_ID=<client_id from step 1>
MW_RID_CLIENT_SECRET=          # empty for public PKCE clients
MW_RID_REDIRECT_URI=https://the-subject.example/auth/callback
MW_RID_SCOPE="openid profile email urn:moonwitness:api"`}</CodeBlock>
            </li>
            <li>
              <strong>Start the sign-in</strong> — build the authorization URL with PKCE (use <code>@moonwitness/rid-sdk</code>):
              <CodeBlock>{`import { buildAuthorizationUrl, createPkcePair } from '@moonwitness/rid-sdk';

const pkce = createPkcePair();
const authUrl = buildAuthorizationUrl({
  authorizationEndpoint: \`\${issuer}/auth\`,
  clientId,
  redirectUri,
  scope: 'openid profile email urn:moonwitness:api',
  state: randomState(),
  codeChallenge: pkce.codeChallenge,
  resource: 'urn:moonwitness:api',
});
// redirect the browser to authUrl; store pkce.codeVerifier in the session`}</CodeBlock>
              The user lands on <code>/login</code>, signs in, and mw-rid redirects back to your
              <code> redirect_uri</code> with <code>?code=…&amp;state=…</code>.
            </li>
            <li>
              <strong>Exchange the code for tokens</strong>:
              <CodeBlock>{`curl -X POST https://<mw-rid-host>/token \\
  -H "content-type: application/x-www-form-urlencoded" \\
  -d "grant_type=authorization_code&code=$CODE" \\
  -d "redirect_uri=$MW_RID_REDIRECT_URI&client_id=$MW_RID_CLIENT_ID" \\
  -d "code_verifier=$CODE_VERIFIER"`}</CodeBlock>
              Response contains <code>access_token</code>, <code>id_token</code>, and <code>refresh_token</code>.
            </li>
            <li>
              <strong>Verify tokens</strong> — fetch <code>GET /jwks</code> and validate the JWT signature,
              <code>iss</code>, <code>aud</code> (= <code>urn:moonwitness:api</code>), and <code>exp</code>.
              The rid-sdk verifier does this for you.
            </li>
            <li>
              <strong>Call userinfo / refresh</strong>:
              <CodeBlock>{`curl https://<mw-rid-host>/me -H "authorization: Bearer $ACCESS_TOKEN"
curl -X POST https://<mw-rid-host>/token \\
  -d "grant_type=refresh_token&refresh_token=$REFRESH_TOKEN&client_id=$MW_RID_CLIENT_ID"`}</CodeBlock>
            </li>
          </ol>
          <p>
            Discovery document: <code>GET /.well-known/openid-configuration</code> ·
            Keys: <code>GET /jwks</code> · Health: <code>GET /health</code>
          </p>
        </CardContent>
      </Card>
    </div>
  );
}

function IdentityApp(): React.JSX.Element {
  const page = currentPage();
  return (
    <main className="mw-rid-shell">
      {page === 'setup' ? <SetupPage /> : page === 'how-to' ? <HowToPage /> : <LoginPage />}
    </main>
  );
}

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(<IdentityApp />);
}
