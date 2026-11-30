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

function renderDoneCard(): React.JSX.Element {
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

async function fetchSetupStatus(): Promise<boolean> {
  try {
    const response = await fetch('/api/setup/status');
    return response.status === 409;
  } catch {
    return false;
  }
}

async function runBootstrap(
  payload: { setupSecret: string; username: string; password: string; email?: string },
): Promise<{ ok: boolean; message?: string }> {
  try {
    const response = await fetch('/api/bootstrap', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (response.ok) return { ok: true };
    const body = (await response.json().catch(() => null)) as { message?: string } | null;
    return { ok: false, message: body?.message ?? `Bootstrap failed (${response.status}).` };
  } catch {
    return { ok: false, message: 'Network error while calling /api/bootstrap.' };
  }
}

function renderSetupForm({
  setupSecret,
  setSetupSecret,
  username,
  setUsername,
  email,
  setEmail,
  password,
  setPassword,
  error,
  busy,
}: {
  setupSecret: string;
  setSetupSecret: (v: string) => void;
  username: string;
  setUsername: (v: string) => void;
  email: string;
  setEmail: (v: string) => void;
  password: string;
  setPassword: (v: string) => void;
  error: string;
  busy: boolean;
}): React.JSX.Element {
  return (
    <>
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
    </>
  );
}

function SetupPage(): React.JSX.Element {
  const [setupSecret, setSetupSecret] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [email, setEmail] = useState('');
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const [checked, setChecked] = useState(false);

  useEffect(() => {
    fetchSetupStatus().then((complete) => {
      setDone(complete);
      setChecked(true);
    });
  }, []);

  if (!checked) return <div className="mw-rid-shell" />;
  if (done) return renderDoneCard();

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    const result = await runBootstrap({ setupSecret, username, password, email: email || undefined });
    setBusy(false);
    if (result.ok) setDone(true);
    else setError(result.message ?? 'Bootstrap failed.');
  }

  return (
    <Card data-testid="rid-card">
      <CardHeader>
        <CardTitle>Set up your identity provider</CardTitle>
        <CardDescription>One-time bootstrap of the Platform Owner account.</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit}>
          {renderSetupForm({
            setupSecret,
            setSetupSecret,
            username,
            setUsername,
            email,
            setEmail,
            password,
            setPassword,
            error,
            busy,
          })}
        </form>
      </CardContent>
    </Card>
  );
}

function interactionUid(): string {
  const fromQuery = new URLSearchParams(window.location.search).get('uid');
  if (fromQuery) return fromQuery;
  const segments = window.location.pathname.split('/').filter(Boolean);
  if (segments[0] === 'interaction' && segments[1]) return segments[1];
  return '';
}

function redirectTarget(body: unknown, uid: string): string {
  const redirectTo = (body as { redirectTo?: string } | null)?.redirectTo;
  return redirectTo ?? `/auth/${encodeURIComponent(uid)}`;
}

async function submitInteractionLogin(
  uid: string,
  username: string,
  password: string,
): Promise<{ ok: boolean; error?: string; redirectTo?: string }> {
  try {
    const response = await fetch(`/interaction/${encodeURIComponent(uid)}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    if (response.ok) {
      return { ok: true, redirectTo: redirectTarget(await response.json().catch(() => null), uid) };
    }
    const body = (await response.json().catch(() => null)) as { error_description?: string; message?: string } | null;
    return {
      ok: false,
      error: body?.error_description ?? body?.message ?? `Sign in failed (${response.status}).`,
    };
  } catch {
    return { ok: false, error: 'Network error during sign in.' };
  }
}

function LoginPage(): React.JSX.Element {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    const uid = interactionUid();
    if (!uid) {
      setError("No active sign-in session. Start the flow from the app's Sign in button.");
      return;
    }
    setBusy(true);
    setError('');
    const result = await submitInteractionLogin(uid, username, password);
    setBusy(false);
    if (!result.ok) {
      setError(result.error ?? 'Sign in failed.');
      return;
    }
    window.location.href = result.redirectTo ?? `/auth/${encodeURIComponent(uid)}`;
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

const STEP1_CURL = `curl -X POST https://<mw-rid-host>/api/admin/clients \\\n  -H "authorization: Bearer $MW_RID_ADMIN_SECRET" \\\n  -H "content-type: application/json" \\\n  -d '{\n    "client_name": "the-subject",\n    "redirect_uris": ["https://the-subject.example/auth/callback"],\n    "grant_types": ["authorization_code", "refresh_token"],\n    "token_endpoint_auth_method": "none",\n    "scope": "openid profile email urn:moonwitness:api"\n  }'`;

const STEP2_ENV = `MW_RID_ISSUER=https://<mw-rid-host>\nMW_RID_CLIENT_ID=<client_id from step 1>\nMW_RID_CLIENT_SECRET=          # empty for public PKCE clients\nMW_RID_REDIRECT_URI=https://the-subject.example/auth/callback\nMW_RID_SCOPE="openid profile email urn:moonwitness:api"`;

const STEP3_AUTH = `import { buildAuthorizationUrl, createPkcePair } from '@moonwitness/rid-sdk';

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
// redirect the browser to authUrl; store pkce.codeVerifier in the session`;

const STEP4_TOKEN = `curl -X POST https://<mw-rid-host>/token \\\n  -H "content-type: application/x-www-form-urlencoded" \\\n  -d "grant_type=authorization_code&code=$CODE" \\\n  -d "redirect_uri=$MW_RID_REDIRECT_URI&client_id=$MW_RID_CLIENT_ID" \\\n  -d "code_verifier=$CODE_VERIFIER"`;

const STEP6_REFRESH = `curl https://<mw-rid-host>/me -H "authorization: Bearer $ACCESS_TOKEN"\ncurl -X POST https://<mw-rid-host>/token \\\n  -d "grant_type=refresh_token&refresh_token=$REFRESH_TOKEN&client_id=$MW_RID_CLIENT_ID"`;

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
              <CodeBlock>{STEP1_CURL}</CodeBlock>
            </li>
            <li>
              <strong>Configure your app environment</strong>:
              <CodeBlock>{STEP2_ENV}</CodeBlock>
            </li>
            <li>
              <strong>Start the sign-in</strong> — build the authorization URL with PKCE
              (use <code>@moonwitness/rid-sdk</code>):
              <CodeBlock>{STEP3_AUTH}</CodeBlock>
              The user lands on <code>/login</code>, signs in, and mw-rid redirects back to your
              <code>redirect_uri</code> with <code>?code=…&state=…</code>.
            </li>
            <li>
              <strong>Exchange the code for tokens</strong>:
              <CodeBlock>{STEP4_TOKEN}</CodeBlock>
              Response contains <code>access_token</code>, <code>id_token</code>, and <code>refresh_token</code>.
            </li>
            <li>
              <strong>Verify tokens</strong> — fetch <code>GET /jwks</code> and validate the JWT signature,
              <code>iss</code>, <code>aud</code> (= <code>urn:moonwitness:api</code>), and <code>exp</code>.
              The rid-sdk verifier does this for you.
            </li>
            <li>
              <strong>Call userinfo / refresh</strong>:
              <CodeBlock>{STEP6_REFRESH}</CodeBlock>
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