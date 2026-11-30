export interface OidcClientMetadata {
  client_id: string;
  client_secret?: string;
  token_endpoint_auth_method?: 'none' | 'client_secret_basic' | 'client_secret_post';
  grant_types?: string[];
  response_types?: string[];
  redirect_uris?: string[];
  scope?: string;
}

export interface InteractionRecord {
  uid: string;
  params: {
    client_id: string;
    redirect_uri: string;
    scope: string;
    state: string;
    nonce?: string;
    resource: string;
    code_challenge: string;
    code_challenge_method: 'S256';
  };
  authorizationCode?: string;
}

export interface AuthorizationCodeRecord {
  code: string;
  grantId: string;
  uid: string;
  accountId: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  resource: string;
  nonce?: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

export interface RefreshTokenRecord {
  token: string;
  grantId: string;
  accountId: string;
  clientId: string;
  scope: string;
  resource: string;
}

export interface DeviceCodeRecord {
  deviceCode: string;
  grantId: string;
  clientId: string;
  scope: string;
  resource: string;
  userCode: string;
  status: 'pending' | 'authorized' | 'denied' | 'expired';
  interval: number;
  accountId?: string;
  authorizationCode?: string;
  codeChallenge?: string;
  codeChallengeMethod?: 'S256';
  lastPolledAt?: number;
  accessTokenIssued?: boolean;
}

export class OidcError extends Error {
  constructor(
    public readonly error: string,
    public readonly errorDescription: string,
    public readonly statusCode: number = 400,
  ) {
    super(errorDescription);
    this.name = 'OidcError';
  }
}
