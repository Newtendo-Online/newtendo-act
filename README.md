# Newtendo Account

An independent JavaScript account service with a web interface and HTTP API. Requires Node.js 24+ and uses the built-in SQLite module.

## Start

From PowerShell in this directory:

    npm start

Open http://127.0.0.1:3000/ . Other pages include /register, /login and /account.

    npm test

The existing data/accounts.sqlite database is preserved. New tables and columns are added on startup. Back up the database before upgrading.

## Features

- Registration, sign-in, scrypt password hashing and revocable sessions.
- Profiles, country, bio, player search, friend requests, favorites and blocking.
- Game presence with a 90-second expiry, play history and a managed game catalog.
- Private saves with a 5 MiB quota per account.
- Reports, admin statistics and account disabling.
- Email verification and password reset with one-time links.
- OAuth authorization codes with PKCE S256.
- A player dashboard and an admin console.

## API

Private player routes require Authorization: Bearer TOKEN. Request bodies use JSON.

| Method | Route | Purpose |
| --- | --- | --- |
| POST | /api/register | username, email, password |
| POST | /api/login | login, password |
| GET | /api/me | Current account |
| POST | /api/logout | Revoke current session |
| GET, PUT | /api/profile | Read or update bio and country |
| GET | /api/players?q=... | Search players |
| GET | /api/friends | Friends, requests and blocks |
| POST | /api/friends/request, /accept, /decline, /remove, /favorite | Player id and optional favorite |
| POST | /api/blocks/add, /remove | Player id |
| GET, PUT | /api/presence | Online friends or update game |
| GET, POST | /api/history | Read or add game history |
| GET | /api/games | Game catalog |
| GET, PUT | /api/saves | List or upload title and base64 data |
| GET, DELETE | /api/save?title=... | Read or delete a save |
| GET | /api/sessions | Active sessions |
| POST | /api/sessions/revoke | Session id |
| POST | /api/reports | message |
| POST | /api/account/delete | password, permanently delete account |
| POST | /api/email/verify-request | Create verification link |
| POST | /api/email/forgot | email, create reset link |
| POST | /api/email/verify, /api/email/reset | token and password for reset |
| GET | /api/email/status | Verification status |
| GET | /api/oauth/authorize | Consent page |
| POST | /api/oauth/token | Exchange code with code_verifier |
| GET | /api/oauth/userinfo | Identity scope |

## Administration

Open /admin. Set NEWTENDO_ADMIN_KEY to enable admin API access and pass it in X-Admin-Key. Admin routes are disabled when no key is set.

GET /api/admin/stats, /api/admin/users and /api/admin/reports provide the overview. POST /api/admin/disable, /api/admin/resolve and /api/admin/games manage accounts, reports and catalog entries. DELETE /api/admin/games?id=... removes a game.

## Email

Development messages are written to data/outbox as JSON files containing links. They are not delivered automatically. NEWTENDO_OUTBOX changes the directory and NEWTENDO_PUBLIC_URL changes the link origin. Protect and remove the files after use.

## Configuration and limits

HOST defaults to 127.0.0.1 and PORT to 3000. DATABASE_PATH changes the SQLite path.

OAuth uses client_id=newtendo-emulator, response_type=code, a loopback redirect_uri and scope=identity. Supply a S256 code_challenge and code_challenge_method=S256. Generate a random verifier and state for each request and validate state on return. Demo links use public test parameters.

This is a local prototype. It does not implement NEX/NPLN or direct Nintendo Switch integration. OAuth access tokens only grant access to userinfo. Pending authorization codes are kept in memory for two minutes.

Before public deployment, add HTTPS, real email delivery, database backups, secret management, privacy policies and stronger abuse protection. Browser sessions are stored in sessionStorage.
