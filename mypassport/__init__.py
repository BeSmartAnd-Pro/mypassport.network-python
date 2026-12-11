"""Server-side Flask integration. OAuth and OIDC validation are delegated to Authlib."""
from urllib.parse import urlparse
from secrets import token_urlsafe
from authlib.integrations.flask_client import OAuth


class ApprovalRequired(RuntimeError):
    """The user must approve this exact retrieval with a vault passkey."""

    def __init__(self, approval_url: str):
        super().__init__('Ultra Security requires approval for this data retrieval.')
        self._approval_url = approval_url

    @property
    def approval_url(self) -> str:
        return self._approval_url


def _check_response(response, issuer: str):
    if response.status_code == 428:
        error = response.json()
        url = error.get('approval_url')
        if error.get('error') == 'interaction_required' and isinstance(url, str) and url.startswith(issuer + '/ultra-security?'):
            raise ApprovalRequired(url)
    response.raise_for_status()


def register_mypassport(app, issuer: str, client_id: str, client_secret: str):
    """Register an Authlib OIDC client; use a server-side Flask session store."""
    issuer = issuer.rstrip('/')
    parsed = urlparse(issuer)
    local = parsed.scheme == 'http' and parsed.hostname in ('localhost', '127.0.0.1', '::1')
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or (parsed.scheme != 'https' and not local):
        raise ValueError('Use HTTPS outside localhost')
    oauth = OAuth(app)
    return oauth.register(
        name='mypassport',
        client_id=client_id,
        client_secret=client_secret,
        server_metadata_url=issuer + '/.well-known/openid-configuration',
        client_kwargs={
            'scope': 'openid', 'code_challenge_method': 'S256',
            'token_endpoint_auth_method': 'client_secret_post',
        },
    )


def authorize(client, redirect_uri: str, scopes: list[str] | None = None, language: str | None = None):
    """Start login with explicit state and nonce. Authlib stores/validates the session."""
    return client.authorize_redirect(
        redirect_uri, **({'ui_locales': language} if language else {}), scope=' '.join(dict.fromkeys(['openid', *(scopes or [])])),
        state=token_urlsafe(32), nonce=token_urlsafe(32),
    )


def profile(client, token: dict) -> dict:
    """Read only currently authorized data. No browser token storage."""
    issuer = client.server_metadata['issuer'].rstrip('/')
    response = client.get(issuer + '/api/profile', token=token, allow_redirects=False)
    _check_response(response, issuer)
    return response.json()


def graphql(client, token: dict, query: str, variables: dict | None = None) -> dict:
    """Execute GraphQL with the application token and current user consent."""
    issuer = client.server_metadata['issuer'].rstrip('/')
    response = client.post(issuer + '/api/graphql', token=token, json={'query': query, 'variables': variables or {}}, allow_redirects=False)
    _check_response(response, issuer)
    return response.json()
