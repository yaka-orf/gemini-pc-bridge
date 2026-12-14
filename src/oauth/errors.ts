export type OAuthErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'unsupported_grant_type'
  | 'unsupported_response_type'
  | 'access_denied';

export class OAuthError extends Error {
  readonly status: number;

  constructor(
    readonly code: OAuthErrorCode,
    message?: string,
  ) {
    super(message ?? code);
    this.name = 'OAuthError';
    this.status = code === 'invalid_client' ? 401 : 400;
  }
}
