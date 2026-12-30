# Guide

Applies to every platform. The platform READMEs show the code.

## Where the token comes from

Your app signs users in with OpenID Connect (authorization code flow, with PKCE) and gets an
**ID token** from the token endpoint. That is what you give this library. It does not run the
sign-in flow, and it does not verify access tokens.

You configure three things:

| Setting | What it is |
|---|---|
| Issuer | The exact `iss` of your Whydah OAuth2Service, typically `https://<host>/oauth2` |
| Client id | Your application's OAuth2 client id, which the token carries in `aud` |
| Accept | The algorithms you trust. There is no default |

Public keys are read from `<issuer>/.well-known/jwks.json`.

## The nonce

Create a random `nonce` for each sign-in, send it in the authorization request, keep it with
the user's session, and pass it to `verify`. It ties the token to that sign-in and stops an
old token from being replayed. If you pass none, it is not checked.

## What is checked

In this order; the first failure rejects the token.

1. `alg` is in your accept list; no `crit` header; `kid` is present.
2. The key found by `kid` is of the right type and for the same algorithm.
3. The signature. A hybrid needs **both** halves.
4. `iss` equals your issuer; `aud` contains your client id (with several audiences, or an
   `azp`, the `azp` must be your client id); `exp` is in the future; `nbf`, if present, is
   not; `nonce` matches. Clock skew allowed: 60 seconds.

A rejection is reported with a short reason that never contains the token. Log the reason; do
not show it to the user. If the reason is that the JWKS cannot be read, the token may be fine
and the sign-in can be retried.

## Keys and rotation

Create one verifier and reuse it: it caches the keys. They are refetched after an hour, and
when a token names an unknown `kid`, at most once a minute. A refetched set replaces the old
one, so a withdrawn key stops working within the hour.

## Migrating to post-quantum

1. Accept the old and the new: `RS256` plus a post-quantum algorithm. The library warns,
   because **this protects nothing yet**.
2. Switch the issuer for your application.
3. Remove `RS256`. Only now does the new signature protect you.

When the hybrid moves to its new name, accept both names during the switch.

## Security

- A forger needs to break only the weakest algorithm you accept.
- The keys arrive over TLS, which today uses classical certificates.
- Larger tokens: a hybrid ID token is around 5,000 characters. It does not fit in a 4 KB
  cookie. Keep it server side.
- A mobile app may verify the ID token it receives, but that does not protect your server.
  The back end must verify every token the app sends it.
- The libraries use different cryptography implementations. We have not checked which of
  them have had an independent audit of ML-DSA; the authors of `noble` (React Native) say
  theirs has not, and we know of none for `pqcrypto` (Dart).
