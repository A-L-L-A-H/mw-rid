import type { OidcClientMetadata } from './types.js';

export function getDefaultPublicClients(): OidcClientMetadata[] {
  return [
    {
      client_id: 'mw-board',
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      redirect_uris: ['http://127.0.0.1:3000/auth/callback', 'http://localhost:3000/auth/callback'],
    },
    {
      client_id: 'mw-echo',
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      redirect_uris: ['http://127.0.0.1:3001/auth/callback', 'http://localhost:3001/auth/callback'],
    },
    {
      client_id: 'mw-mylove',
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      redirect_uris: ['http://127.0.0.1:4460/auth/callback', 'http://localhost:4460/auth/callback'],
    },
  ];
}

