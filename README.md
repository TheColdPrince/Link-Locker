# Link Locker

A small, self-hosted PHP app that password-protects any URL. You paste a link, set a password, and get a short link to share. Visitors must enter the password before they are redirected to the destination.

## Features

- Password-protect any `http://` or `https://` URL
- Destination stays hidden until the correct password is entered
- Passwords stored as one-way hashes (`password_hash`), rehashed automatically when PHP's defaults change
- Fully random, non-sequential short codes
- Configurable expiry for guests and signed-in users, with automatic cleanup
- Rate limiting on password attempts and link creation (IPs stored only as HMAC hashes)
- CSRF protection, strict Content-Security-Policy, clickjacking and Host-header protection
- No framework, no Composer dependencies, no JavaScript build step

## Requirements

- PHP 8.0 or newer with the `pdo_mysql` extension
- MySQL 5.7+ or MariaDB 10.3+

## Installation

1. Clone the repository.

   ```bash
   git clone https://github.com/YOUR-USERNAME/link-locker.git
   cd link-locker
   ```

2. Create the database tables.

   ```bash
   mysql -u root -p your_database < database/schema.sql
   ```

3. Create your config file and edit it.

   ```bash
   cp config/config.example.php config/config.php
   ```

   At minimum, set `base_url`, `allowed_hosts`, the `db` credentials, and a long random `secret`:

   ```bash
   php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"
   ```

4. Point your web server's document root at the `public/` directory. This keeps `config/` and `src/` outside the web root.

   For a quick local test:

   ```bash
   php -S localhost:8000 -t public
   ```

## Signed-in users

Link Locker has no accounts of its own. To give your own signed-in users a longer expiry, set `auth` in `config/config.php` to a callable that returns `true` for a signed-in visitor:

```php
'auth' => static function (): bool {
    return !empty($_SESSION['user_id']);
},
```

If your site uses its own session name, start that session in the callable (or before including the app) so the check can see it.

## Cleanup

Expired links are deleted on roughly 1 in 100 requests. On busy sites you may prefer a cron job:

```sql
DELETE FROM link_locker_links WHERE expires_at <= UTC_TIMESTAMP();
DELETE FROM link_locker_attempts WHERE attempted_at < UTC_TIMESTAMP() - INTERVAL 1 DAY;
```

## Security notes

- Link Locker hides a URL behind a password. It does not encrypt the destination page itself; anyone with the password can share the destination URL once they reach it.
- Encourage strong passwords. Rate limiting slows guessing, but a weak password is still the weakest point.
- Only enable `trust_proxy` if you run behind a reverse proxy you control.

Please report security issues privately rather than opening a public issue.

## License

MIT. See [LICENSE](LICENSE).
