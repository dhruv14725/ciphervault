# CipherVault: File Encryption and Decryption Tool

A full-stack web application, written in Python (Flask), for encrypting and decrypting files with a password.
Sealed files are stored in a personal vault, tracked in a database and protected by user accounts.

> **Status:** built and tested locally (26 automated tests plus a browser walk-through).
> It has **not** been deployed to any hosting provider. Follow the deployment section to put it online.

## Features

| Area | What is implemented |
|---|---|
| Encryption | AES-256-GCM, key derived from the password with scrypt (random salt per file), 1 MiB authenticated chunks, tamper / truncation / wrong-password detection |
| Encrypt | Drag-and-drop upload, upload progress bar, password strength meter, secure password generator, optional label, SHA-256 of the sealed file |
| Decrypt | Decrypt any `.cvault` file you upload, or decrypt a file in your vault; original filename is restored from inside the encrypted data |
| Vault | Search, sort, pagination, download sealed file, decrypt, integrity verify, edit label, delete |
| Accounts | Register, sign in, sign out, change name / password, lockout after repeated failures, sessions expire after 8 h |
| Admin | User list, enable / disable, promote / demote, delete (also removes the user's files), global activity feed |
| Audit | Activity log for sign-ins, encrypt, decrypt, downloads, verifies, deletes |
| Security | CSRF tokens, scrypt-hashed account passwords, strict Content-Security-Policy, secure cookies, per-user storage quota, upload size limit, owner checks on every file, safe redirects, security headers, generic login errors |
| UI | Responsive (phone, tablet, desktop), keyboard accessible, toasts, loading states, error pages |

## Technology

Python 3.10+, Flask 3, `cryptography`, SQLite, vanilla JavaScript and CSS (no build step), Gunicorn for production, Docker.

## Project structure

```
ciphervault/
├── app/
│   ├── __init__.py        application factory, error handlers
│   ├── config.py          environment-based settings
│   ├── crypto.py          AES-256-GCM + scrypt file format (.cvault)
│   ├── db.py              SQLite helpers
│   ├── security.py        CSRF, auth decorators, headers, validation
│   ├── auth.py            register / login / logout
│   ├── pages.py           HTML pages
│   ├── api.py             JSON and download API
│   ├── cli.py             init-db, seed-db, create-admin
│   ├── templates/         Jinja2 templates
│   └── static/            css/, js/, img/
├── database/
│   ├── schema.sql         tables and indexes
│   └── seed.sql           demo users and activity
├── docs/API.md            endpoint reference
├── tests/test_app.py      26 tests
├── wsgi.py  Procfile  Dockerfile  docker-compose.yml  render.yaml
├── requirements.txt  .env.example  .gitignore
└── README.md
```

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                 # Windows: copy .env.example .env

flask --app wsgi init-db             # create the database (also happens automatically on start)
flask --app wsgi seed-db             # OPTIONAL: demo users + 3 sample encrypted files
flask --app wsgi run                 # http://127.0.0.1:5000
```

If you use `.env`, load it by exporting the variables or running through `python-dotenv`
(`pip install python-dotenv`, then `flask --app wsgi run` reads `.env` automatically).

### Demo logins (after `seed-db`, local testing only)

| Role | E-mail | Password |
|---|---|---|
| Administrator | `admin@ciphervault.local` | `Admin@12345` |
| User | `demo@ciphervault.local` | `Demo@12345` |

The three sample files in the demo vault use the encryption password `Vault@Demo1`.
**Never run `seed-db` on a public server.**

### Create a real administrator

```bash
flask --app wsgi create-admin
```

or set `ADMIN_EMAIL` and `ADMIN_PASSWORD` in the environment; the account is created on first start if no admin exists.
Remove `ADMIN_PASSWORD` from the environment afterwards.

### Run the tests

```bash
python -m unittest discover -s tests -t .
```

## Database

SQLite file at `DATABASE_PATH` (default `instance/ciphervault.db`). Encrypted files live in `STORAGE_DIR`
(default `instance/vault/<user id>/`). Tables: `users`, `files`, `activity_log` (see `database/schema.sql`).
The schema is applied automatically at start-up and is safe to re-run.

To load the SQL manually: `sqlite3 instance/ciphervault.db < database/schema.sql` (and optionally `database/seed.sql`).

**Back up both the database file and the storage directory together.** A database row without its file, or the reverse, is useless.

SQLite fits a single-server deployment. If you need several app servers, move the metadata to PostgreSQL
and the files to object storage (the code that touches them is isolated in `app/db.py` and `app/api.py`).

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `APP_ENV` | `development` | `production` enforces `SECRET_KEY` and secure cookies |
| `SECRET_KEY` | none | **Required in production.** `python -c "import secrets; print(secrets.token_hex(32))"` |
| `DATABASE_PATH` | `instance/ciphervault.db` | SQLite file |
| `STORAGE_DIR` | `instance/vault` | Where sealed files are stored |
| `MAX_UPLOAD_MB` | `50` | Per-file upload limit |
| `USER_QUOTA_MB` | `500` | Per-user vault size |
| `SESSION_COOKIE_SECURE` | `true` in production | Send cookies over HTTPS only. Set `false` only for plain-HTTP testing |
| `TRUSTED_PROXIES` | `0` | Set `1` behind a reverse proxy so client IPs and HTTPS are detected correctly |
| `SCRYPT_N_LOG2` | `15` | Key-derivation cost (14 to 20). Higher is slower and stronger |
| `MAX_LOGIN_ATTEMPTS` / `LOCKOUT_MINUTES` | `5` / `15` | Login lockout |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | empty | Optional first-admin bootstrap |

## Deploy

All options need **persistent storage** for the database and vault directory, and **HTTPS**.
Pick a host that offers a persistent disk or volume.

### Option A: Docker (any VPS)

```bash
echo "SECRET_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')" > .env
echo "ADMIN_EMAIL=you@example.com"  >> .env
echo "ADMIN_PASSWORD=Use-A-Long-Password-1" >> .env
echo "SESSION_COOKIE_SECURE=true"   >> .env
echo "TRUSTED_PROXIES=1"            >> .env
docker compose up -d --build        # listens on :8000; data in the vault-data volume
```

Put a reverse proxy in front for HTTPS. With Caddy (automatic Let's Encrypt certificates), `Caddyfile`:

```
vault.example.com {
    request_body { max_size 60MB }
    reverse_proxy 127.0.0.1:8000
}
```

Point the domain's DNS `A` record at the server, open ports 80 and 443, run `caddy run`. With Nginx, add
`client_max_body_size 60m;` and `proxy_set_header X-Forwarded-Proto $scheme;`, then use `certbot --nginx`.

### Option B: Render

1. Push this folder to a Git repository.
2. In Render choose **New → Blueprint** and select the repository (`render.yaml` is included).
3. Set `ADMIN_EMAIL` and `ADMIN_PASSWORD` when prompted. The blueprint attaches a 5 GB disk at `/var/data`
   (disks need a paid instance) and generates `SECRET_KEY`.
4. Add your custom domain under **Settings → Custom Domains**; HTTPS is automatic.

### Option C: Railway / Fly.io / any PaaS

Build: `pip install -r requirements.txt`. Start: `gunicorn wsgi:app --workers 2 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT`
(the `Procfile` has this). Attach a volume, set `DATABASE_PATH` and `STORAGE_DIR` to paths on it, and set
`APP_ENV=production`, `SECRET_KEY`, `SESSION_COOKIE_SECURE=true`, `TRUSTED_PROXIES=1`.

### Production checklist

- [ ] `SECRET_KEY` is long, random and private
- [ ] HTTPS works and `SESSION_COOKIE_SECURE=true`
- [ ] `seed-db` was **not** run; demo accounts do not exist
- [ ] Persistent volume mounted; backups scheduled for database and vault together
- [ ] Reverse proxy body-size limit is above `MAX_UPLOAD_MB`
- [ ] Health check configured on `/health`

## Security model (read this)

- Files are encrypted **on the server**. The password and file are in server memory while processing and are never stored or logged,
  but anyone who controls the server (or can read its traffic without HTTPS) could capture them. For highly sensitive data, self-host it and always use HTTPS.
- **A lost encryption password cannot be recovered.** There is no backdoor.
- Passwords of 8 characters are accepted; prefer long passphrases (the Generate button makes a 20-character random one).
- Login lockout is per account and stored in the database. For internet-facing use, also add rate limiting at the proxy.
- Use the file format independently of the app: the layout is documented at the top of `app/crypto.py`.

## Troubleshooting

| Problem | Fix |
|---|---|
| `SECRET_KEY must be set` | Set `SECRET_KEY` when `APP_ENV=production` |
| Cannot sign in over plain HTTP in production mode | Set `SESSION_COOKIE_SECURE=false` for HTTP testing only |
| `413` on upload | Raise `MAX_UPLOAD_MB` and the proxy body limit |
| Files vanish after redeploy | The host has no persistent disk; mount one and point `DATABASE_PATH` / `STORAGE_DIR` at it |
| `database is locked` | SQLite handles light traffic; run one app instance, or migrate to PostgreSQL |
