import json
import time
import unittest
from urllib.parse import urlparse, parse_qs
from authlib.jose import JsonWebKey, jwt
from flask import Flask
import requests_mock
from mypassport import register_mypassport, authorize, profile, graphql, ApprovalRequired


class ClientTest(unittest.TestCase):
    def test_ultra_approval_url_is_exposed_for_profile_and_graphql(self):
        self.client.server_metadata['issuer'] = self.issuer
        url = self.issuer + '/ultra-security?approval=request-id'
        self.mock.get(self.issuer + '/api/profile', status_code=428, json={'error': 'interaction_required', 'approval_url': url})
        self.mock.post(self.issuer + '/api/graphql', status_code=428, json={'error': 'interaction_required', 'approval_url': url})
        with self.app.test_request_context():
            for retrieve in [lambda: profile(self.client, {'access_token': 'token', 'token_type': 'Bearer'}), lambda: graphql(self.client, {'access_token': 'token', 'token_type': 'Bearer'}, '{ me { sub } }')]:
                with self.assertRaises(ApprovalRequired) as raised:
                    retrieve()
                self.assertEqual(url, raised.exception.approval_url)

    def setUp(self):
        self.app = Flask(__name__)
        self.app.config['SECRET_KEY'] = 'test-only-session-secret'
        self.app.config['TESTING'] = True
        self.issuer = 'https://passport.example'
        self.key = JsonWebKey.generate_key('RSA', 2048, is_private=True, options={'kid': 'test'})
        self.client = register_mypassport(self.app, self.issuer, 'client-id', 'secret')

        @self.app.get('/login')
        def login():
            return authorize(self.client, 'https://shop.example/callback', ['given_name'], language='de')

        @self.app.get('/callback')
        def callback():
            token = self.client.authorize_access_token()
            claims = token['userinfo']
            return {'iss': claims['iss'], 'sub': claims['sub'], 'data': profile(self.client, token)}

        self.browser = self.app.test_client()
        self.mock = requests_mock.Mocker()
        self.mock.start()
        self.addCleanup(self.mock.stop)
        self.mock.get(self.issuer + '/.well-known/openid-configuration', json={
            'issuer': self.issuer, 'authorization_endpoint': self.issuer + '/oauth/authorize',
            'token_endpoint': self.issuer + '/oauth/token', 'userinfo_endpoint': self.issuer + '/oauth/userinfo',
            'jwks_uri': self.issuer + '/.well-known/jwks.json', 'id_token_signing_alg_values_supported': ['RS256'],
            'response_types_supported': ['code'], 'token_endpoint_auth_methods_supported': ['client_secret_post'],
        })
        self.mock.get(self.issuer + '/.well-known/jwks.json', json={'keys': [self.key.as_dict(is_private=False)]})
        self.mock.get(self.issuer + '/api/profile', json={'sub': 'pairwise-subject', 'given_name': 'Anna'})

    def test_graphql_uses_the_bearer_session_and_variables(self):
        self.client.server_metadata['issuer'] = self.issuer
        with self.app.test_request_context():
            self.mock.post(self.issuer + '/api/graphql', json={'data': {'me': {'sub': 'subject'}}})
            payload = graphql(self.client, {'access_token': 'access-token', 'token_type': 'Bearer'}, 'query { me { sub } }', {'id': 'address'})
            self.assertEqual('subject', payload['data']['me']['sub'])
            self.assertEqual('Bearer access-token', self.mock.last_request.headers['Authorization'])
            self.assertEqual({'query': 'query { me { sub } }', 'variables': {'id': 'address'}}, self.mock.last_request.json())

    def start(self):
        response = self.browser.get('/login')
        self.assertEqual(302, response.status_code)
        query = parse_qs(urlparse(response.location).query)
        self.assertEqual(['S256'], query['code_challenge_method'])
        self.assertEqual(['de'], query['ui_locales'])
        self.assertGreaterEqual(len(query['state'][0]), 16)
        self.assertGreaterEqual(len(query['nonce'][0]), 16)
        return query

    def token(self, query, overrides=None):
        claims = {'iss': self.issuer, 'sub': 'pairwise-subject', 'aud': 'client-id',
                  'iat': int(time.time()), 'exp': int(time.time()) + 600, 'nonce': query['nonce'][0]}
        claims.update(overrides or {})
        encoded = jwt.encode({'alg': 'RS256', 'kid': 'test'}, claims, self.key).decode()
        self.mock.post(self.issuer + '/oauth/token', json={
            'access_token': 'access-token', 'token_type': 'Bearer', 'expires_in': 600, 'id_token': encoded,
        })

    def test_signed_login_and_current_profile(self):
        query = self.start()
        self.token(query)
        response = self.browser.get('/callback?code=valid&state=' + query['state'][0])
        self.assertEqual(200, response.status_code)
        self.assertEqual('pairwise-subject', response.json['sub'])
        self.assertEqual('Anna', response.json['data']['given_name'])
        token_request = next(r for r in self.mock.request_history if r.url.endswith('/oauth/token'))
        params = parse_qs(token_request.text)
        self.assertIn('code_verifier', params)
        self.assertEqual(['secret'], params['client_secret'])

    def test_state_mismatch_is_rejected(self):
        self.start()
        with self.assertRaises(Exception):
            self.browser.get('/callback?code=valid&state=wrong-state')
        self.assertFalse(any(r.url.endswith('/oauth/token') for r in self.mock.request_history))

    def test_wrong_nonce_is_rejected(self):
        query = self.start()
        self.token(query, {'nonce': 'wrong'})
        with self.assertRaises(Exception):
            self.browser.get('/callback?code=valid&state=' + query['state'][0])

    def test_wrong_audience_is_rejected(self):
        query = self.start()
        self.token(query, {'aud': 'another-client'})
        with self.assertRaises(Exception):
            self.browser.get('/callback?code=valid&state=' + query['state'][0])

    def test_remote_http_is_rejected(self):
        with self.assertRaises(ValueError):
            register_mypassport(self.app, 'http://remote.example', 'client', 'secret')


if __name__ == '__main__':
    unittest.main()
