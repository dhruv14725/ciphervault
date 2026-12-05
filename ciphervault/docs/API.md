# CipherVault API

Base URL: your site root. All `/api` routes need a signed-in session cookie. State-changing requests
(`POST`, `PATCH`, `DELETE`) must send the CSRF token from `<meta name="csrf-token">` in the `X-CSRF-Token` header.
Errors are JSON: `{"error": "message", "field": "optional input name"}`.

| Method | Path | Body | Success | Errors |
|---|---|---|---|---|
| POST | `/api/encrypt` | multipart: `file`, `password`, `confirm_password`, `label?` | `201 {"file": {...}}` | 400 validation, 413 too large / quota |
| POST | `/api/decrypt` | multipart: `file` (.cvault), `password` | `200` original file bytes, header `X-Original-Filename` | 400 wrong password / invalid file |
| GET | `/api/files?q=&sort=&page=` | `sort`: newest, oldest, name, size | `200 {"items": [...], "total", "page", "pages"}` | |
| GET | `/api/files/<id>` | | `200 {"file": {...}}` | 404 |
| PATCH | `/api/files/<id>` | JSON `{"label": "..."}` | `200 {"file": {...}}` | 400, 404 |
| DELETE | `/api/files/<id>` | | `200 {"ok": true}` | 404 |
| GET | `/api/files/<id>/download` | | `200` sealed `.cvault` file | 404 |
| POST | `/api/files/<id>/decrypt` | JSON `{"password": "..."}` | `200` original file bytes | 400, 404 |
| POST | `/api/files/<id>/verify` | | `200 {"ok": bool, "sha256": "..."}` | 404 |
| GET | `/api/stats` | | `200 {"files", "bytes_used", "quota_bytes"}` | |
| GET | `/api/activity` | | `200 {"items": [...]}` (latest 50) | |
| PATCH | `/api/profile` | JSON `{"name"}` | `200 {"name"}` | 400 |
| POST | `/api/profile/password` | JSON `{"current_password","new_password","confirm_password"}` | `200 {"ok": true}` | 400 |
| PATCH | `/api/admin/users/<id>` | JSON `{"is_active"?, "role"?}` | `200 {"ok": true}` | 400, 403, 404 |
| DELETE | `/api/admin/users/<id>` | | `200 {"ok": true}` | 400, 403, 404 |

Page routes: `/`, `/login`, `/register`, `/dashboard`, `/encrypt`, `/decrypt`, `/vault`, `/activity`, `/profile`, `/admin`, `/health`.

File object: `{id, name, label, original_size, encrypted_size, sha256, downloads, created_at, updated_at}`.
