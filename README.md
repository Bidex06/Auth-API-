# AuthAPI — Full-Stack Authentication System

A production-grade auth API built with **ASP.NET Core 8** + **React 18 (Vite)**, backed by PostgreSQL.

---

## Features

| Feature | Details |
|---|---|
| **JWT Access Tokens** | Short-lived (15 min), signed HS256, carry role + permission claims |
| **Refresh Token Rotation** | httpOnly cookie, SHA-256 hashed in DB, automatic rotation on every use |
| **Reuse Detection** | Re-presenting a rotated token revokes all active sessions for that user |
| **Brute-Force Protection** | 5 failed attempts → 15-min lockout, per account |
| **Role-Based Auth** | `User` and `Admin` roles embedded in JWT |
| **Permission Policies** | Fine-grained `users.read`, `users.manage`, `profile.read` claims-based policies |
| **Rate Limiting** | 10 req/min on auth endpoints (per IP), 100 req/min global |
| **Google Sign-In** | ID token verified server-side via `Google.Apis.Auth` |
| **Serilog** | Structured JSON logging to console + rolling file (`logs/`) |
| **Swagger / OpenAPI** | Full docs with JWT bearer auth UI at `/swagger` |

---

## Project Structure

```
AuthApi/          → ASP.NET Core 8 backend
  Authorization/  → Permission requirement + handler + policy extensions
  Controllers/    → AuthController (all endpoints)
  Data/           → AppDbContext
  DTOs/           → Request/response shapes
  Middleware/     → Global exception handler
  Migrations/     → EF Core migrations
  Models/         → User, RefreshToken
  Services/       → TokenService, AuthService, GoogleAuthService
  Startup/        → AdminSeeder

frontend/         → React 18 + Vite + Tailwind CSS v4
  src/
    api/          → Axios instance with silent refresh interceptor
    context/      → AuthContext (user state, login, logout)
    pages/        → LoginPage, RegisterPage, DashboardPage, AdminPage
```

---

## Backend Setup

### 1. Configure secrets

The `appsettings.json` file has **empty placeholders** — fill these in locally or via environment variables / user-secrets:

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Host=...;Port=5432;Database=authdb;Username=...;Password=..."
  },
  "Jwt": {
    "Key": "a-random-256-bit-secret-at-least-32-chars",
    "Issuer": "AuthApi"
  },
  "Google": {
    "ClientId": "your-google-oauth-client-id.apps.googleusercontent.com"
  },
  "Frontend": {
    "Url": "http://localhost:5173"
  },
  "Admin": {
    "SeedEmail": "your-admin-email@example.com"
  }
}
```

> **Tip:** Use `dotnet user-secrets` in development so nothing sensitive ever touches source control.

### 2. Run the new migration

The schema has changed (new columns on `Users`, new `RefreshTokens` table):

```bash
cd AuthApi/AuthApi
dotnet ef migrations add AddRefreshTokensAndRoles
dotnet ef database update
```

### 3. Start the API

```bash
dotnet run
# → http://localhost:5036
# → Swagger UI: http://localhost:5036/swagger
```

### 4. Create your first Admin

1. Register normally at `POST /api/auth/register` with the email you set in `Admin:SeedEmail`.
2. Restart the API — `AdminSeeder` will promote that account to Admin on startup.

---

## Frontend Setup

```bash
cd frontend
cp .env.example .env
# → set VITE_GOOGLE_CLIENT_ID in .env

npm install
npm run dev
# → http://localhost:5173
```

---

## API Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/api/auth/register` | — | Create account |
| `POST` | `/api/auth/login` | — | Login → access token + refresh cookie |
| `POST` | `/api/auth/google` | — | Google Sign-In |
| `POST` | `/api/auth/refresh` | cookie | Rotate refresh token, get new access token |
| `POST` | `/api/auth/logout` | cookie | Revoke session |
| `GET` | `/api/auth/me` | JWT | Get own profile |
| `GET` | `/api/auth/users` | Admin | List all users |
| `PATCH` | `/api/auth/users/{id}/role` | Admin | Promote / demote a user |

---

## Token Architecture

```
Login
  │
  ├── Access Token (15 min)  →  returned in JSON body
  │     carries: userId, email, role, permissions[]
  │
  └── Refresh Token (7 days) →  httpOnly cookie, path=/api/auth
        stored as SHA-256 hash only, raw value never persisted

/api/auth/refresh
  ├── Reads httpOnly cookie
  ├── Verifies hash against DB
  ├── Revokes old token, issues new one (rotation)
  └── Returns new access token in JSON

Reuse detection
  └── If a previously-rotated token is presented again →
        all active sessions for that user are revoked
```

---

## Google OAuth Setup

1. Go to [Google Cloud Console](https://console.cloud.google.com/) → APIs & Services → Credentials.
2. Create an **OAuth 2.0 Client ID** (Web application).
3. Add `http://localhost:5173` to **Authorized JavaScript origins**.
4. Copy the Client ID into both `appsettings.json` (`Google:ClientId`) and `frontend/.env` (`VITE_GOOGLE_CLIENT_ID`).

---

## Deployment Notes

- Set `Frontend:Url` to your actual frontend domain (CORS is restricted to this origin).
- The `Secure` flag on the refresh cookie is automatically enabled outside Development.
- Rotate `Jwt:Key` with at least 32 random characters in production.
- Add `logs/` to your `.gitignore` (already included).
