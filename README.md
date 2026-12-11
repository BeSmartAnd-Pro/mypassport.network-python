# mypassport dla Flask

## Instalacja

Wymaga Pythona 3.11 lub nowszego.

```sh
python -m pip install https://github.com/BeSmartAnd-Pro/mypassport.network-python/releases/download/v0.1.0/mypassport_network_client-0.1.0-py3-none-any.whl
```

## Logowanie

Skonfiguruj sesje Flask przechowywane po stronie serwera, np. z Flask-Session. Ustaw klucz sesji i bezpieczne cookie, a poza localhostem używaj HTTPS. Zarejestruj pełny adres callbacku w portalu mypassport i użyj go jako `callback_uri`.

```python
from flask import redirect
from mypassport import authorize, profile, register_mypassport

passport = register_mypassport(app, issuer, client_id, client_secret)

@app.get('/login')
def login():
    return authorize(passport, callback_uri, ['given_name', 'addresses:read'])

@app.get('/callback')
def callback():
    token = passport.authorize_access_token()
    claims = token['userinfo']
    data = profile(passport, token)
    # Powiąż konto po (claims['iss'], claims['sub']) i zaloguj użytkownika w aplikacji.
    return redirect('/konto')
```

Obsłuż anulowanie logowania w callbacku. Tokeny przechowuj na serwerze. Jeśli aplikacja odświeża tokeny, zapisuj nowy refresh token atomowo i blokuj równoległe odświeżanie.

## Przycisk logowania

Skopiuj CSS i logo z `mypassport/static/` do katalogu statycznego aplikacji. Ustaw adres przycisku na trasę, która wywołuje `authorize()`, np. `/login`. Etykiety przycisku znajdziesz w `mypassport/static/labels.json`. Aby zasugerować język logowania, podaj w `authorize()` np. `language="en"`.

## GraphQL

Użyj `graphql(client, token, query, variables)` i sprawdzaj pole `errors` w odpowiedzi. Dostęp do danych zależy od zgody użytkownika. Schemat SDL znajdziesz pod `/developers/schema`.

## Edytor adresu

Z zakresem `addresses:write` otwórz sesję edytora przez `POST /api/widget-sessions`. Użytkownik zapisuje zmiany w oknie mypassport. Do odczytu zapisanego adresu potrzebujesz zakresu `addresses:read`.
