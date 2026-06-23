# JWT Architecture Hardening: Preventing Algorithm Switching and Key Confusion

## Project Overview

This project demonstrates secure JWT validation in Node.js and compares a vulnerable implementation with a secure implementation. It focuses on three common JWT verification flaws:

- Algorithm Switching
- alg:none bypass
- Key Confusion attacks

The code uses Express and jsonwebtoken with hardcoded users and keys. No database, login system, sessions, OAuth, or refresh tokens are included.

## Vulnerability Analysis

Some JWT implementations trust the `alg` value supplied in the JWT header. When a server follows this untrusted value directly, attackers can influence how signature validation is performed.

In this project:

- `vulnerable.js` trusts `jwt.header.alg` and verifies based on attacker supplied algorithm data.
- `secure.js` uses server side algorithm configuration and matching keys.

## Attack Vector

### alg:none

1. Remove the token signature.
2. Set `alg` to `none` in the header.
3. Weak implementations accept the unsigned token.

### Key Confusion

1. Obtain the server RSA public key.
2. Change the token algorithm to `HS256`.
3. Use the public key as the HMAC secret.
4. Sign a forged token.
5. Weak implementations incorrectly accept it.

## Secure Design

The secure server ignores the JWT header when deciding verification behavior. It uses predefined issuer to algorithm and key mappings:

- `demo-hs` is fixed to `HS256` and the HMAC secret.
- `demo-rs` is fixed to `RS256` and the RSA public key.

The server rejects:

- `none`
- Unknown algorithms
- Algorithm mismatch
- Invalid signatures

This prevents algorithm switching and key confusion by enforcing fixed verification rules.

## Comparison Table

| Vulnerable                  | Secure                  |
| --------------------------- | ----------------------- |
| Trusts JWT header           | Ignores JWT header      |
| Accepts algorithm switching | Fixed algorithm mapping |
| Vulnerable to Key Confusion | Correct key separation  |
| Weak verification           | Strict verification     |

## Running

Install dependencies:

```bash
npm install
```

Run vulnerable server:

```bash
npm run vulnerable
```

Run secure server:

```bash
npm run secure
```

Run automated demonstration checks:

```bash
npm run demo:check
```

This command starts both APIs on temporary ports, runs valid and attack token checks, prints PASS or FAIL lines, and exits.

Expected output:

```
PASS vulnerable valid token expected=200 got=200
PASS secure valid token expected=200 got=200
PASS vulnerable alg none expected=200 got=200
PASS secure alg none expected=401 got=401
PASS vulnerable key confusion expected=200 got=200
PASS secure key confusion expected=401 got=401
Summary pass=6 fail=0
Result: PASS
```

To see what a failure looks like, run:

```bash
npm run demo:fail
```

This sends attack tokens to the secure server but expects them to succeed. Since the secure server rejects them, the expected output is:

```
--- Intentionally wrong expectations (demo of FAIL output) ---
FAIL secure alg none SHOULD_FAIL expected=200 got=401
FAIL secure key confusion SHOULD_FAIL expected=200 got=401
Summary pass=0 fail=2
Result: FAIL
```

If a port is already in use, run with a custom port:

```bash
PORT=3002 npm start
```

Default `npm start` runs the secure server.

## Endpoints

Both servers expose:

- `GET /profile` for JWT protected access
- `GET /token/hs` for sample HS256 token
- `GET /token/rs` for sample RS256 token

`/token/*` endpoints are for demonstration only.
