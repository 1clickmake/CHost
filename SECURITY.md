# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` (main) | :white_check_mark: |

## Built-in Security Controls

- **Authentication**: Argon2id password hashing (`$argon2`), optional TOTP 2FA, IP-based brute-force lockout (`LOGIN_LOCK_SECS`), random 32-char JWT secret (with `CHOST_JWT_SECRET` env override), `HttpOnly; SameSite=Strict` cookies (auto `Secure` behind HTTPS).
- **File & Command Safety**: `fs::canonicalize()` path sandboxing restricting file explorer access to `/www/wwwroot`, `/www/backup`, `/var/log`, `/etc/nginx`, `/etc/caddy`; direct `Command::new` binary execution without shell string interpolation.
- **Input Validation**: Strict DNS domain label validation (`is_valid_domain`), Git URL scheme/shell guard (`validate_git_url`), and parameterized SQLite queries.

## Reporting a Vulnerability

Please report security issues privately to **info@cmake.work** with reproduction steps.
We aim to acknowledge reports within **24–48 hours** and release patches promptly.
