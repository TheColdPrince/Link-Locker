<?php
declare(strict_types=1);

const LL_CODE_ALPHABET = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/** Escape a value for HTML output. */
function e(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/* -------------------------------------------------------------------------
 * Environment
 * ---------------------------------------------------------------------- */

function ll_db(array $config): PDO
{
    $db = $config['db'] ?? [];

    return new PDO(
        (string) ($db['dsn'] ?? ''),
        (string) ($db['user'] ?? ''),
        (string) ($db['pass'] ?? ''),
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]
    );
}

function ll_is_https(): bool
{
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (string) ($_SERVER['SERVER_PORT'] ?? '') === '443';
}

function ll_send_security_headers(): void
{
    if (headers_sent()) {
        return;
    }

    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header(
        "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; "
        . "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
    );
}

function ll_enforce_allowed_host(array $config): void
{
    $allowed = array_map('strtolower', (array) ($config['allowed_hosts'] ?? []));

    if ($allowed === [] || PHP_SAPI === 'cli') {
        return;
    }

    $host = strtolower(trim((string) ($_SERVER['HTTP_HOST'] ?? '')));

    if (preg_match('/^\[([^\]]+)\](?::\d+)?$/', $host, $m)) {
        $host = $m[1];
    } else {
        $host = preg_replace('/:\d+$/', '', $host) ?? $host;
    }

    if (!in_array($host, $allowed, true)) {
        http_response_code(400);
        exit('Invalid host.');
    }
}

function ll_start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    session_name('ll_session');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => ll_is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

function ll_is_logged_in(array $config): bool
{
    $auth = $config['auth'] ?? null;

    if (!is_callable($auth)) {
        return false;
    }

    try {
        return (bool) $auth();
    } catch (Throwable $e) {
        error_log('Link Locker auth hook error: ' . $e->getMessage());
        return false;
    }
}

/* -------------------------------------------------------------------------
 * CSRF
 * ---------------------------------------------------------------------- */

function ll_csrf_token(): string
{
    if (empty($_SESSION['ll_csrf']) || !is_string($_SESSION['ll_csrf'])) {
        $_SESSION['ll_csrf'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['ll_csrf'];
}

function ll_csrf_valid(string $token): bool
{
    return $token !== ''
        && isset($_SESSION['ll_csrf'])
        && is_string($_SESSION['ll_csrf'])
        && hash_equals($_SESSION['ll_csrf'], $token);
}

/* -------------------------------------------------------------------------
 * Links
 * ---------------------------------------------------------------------- */

/** Fully random short code. Reveals nothing about when or by whom it was made. */
function ll_generate_code(PDO $pdo, int $length): string
{
    $length = max(8, min(32, $length));
    $max = strlen(LL_CODE_ALPHABET) - 1;
    $check = $pdo->prepare('SELECT 1 FROM link_locker_links WHERE short_code = :code LIMIT 1');

    for ($attempt = 0; $attempt < 10; $attempt++) {
        $code = '';
        for ($i = 0; $i < $length; $i++) {
            $code .= LL_CODE_ALPHABET[random_int(0, $max)];
        }

        $check->execute(['code' => $code]);
        if (!$check->fetchColumn()) {
            return $code;
        }
    }

    throw new RuntimeException('Unable to allocate a unique short code.');
}

/** Accept only absolute http(s) URLs. */
function ll_validate_url(string $value): ?string
{
    $value = trim($value);

    if ($value === '' || strlen($value) > 2048) {
        return null;
    }

    if (filter_var($value, FILTER_VALIDATE_URL) === false) {
        return null;
    }

    $scheme = strtolower((string) parse_url($value, PHP_URL_SCHEME));

    return in_array($scheme, ['http', 'https'], true) ? $value : null;
}

/** Accept a bare code or a full protected link and return the code, or ''. */
function ll_extract_code(string $value): string
{
    $value = trim($value);

    if ($value !== '' && filter_var($value, FILTER_VALIDATE_URL)) {
        parse_str((string) parse_url($value, PHP_URL_QUERY), $params);
        $value = isset($params['link']) ? trim((string) $params['link']) : '';
    }

    return preg_match('/^[A-Za-z0-9]{6,32}$/', $value) ? $value : '';
}

function ll_expiry(array $config, string $scope): string
{
    $modifier = (string) ($config['ttl'][$scope] ?? '+1 month');
    $expires = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->modify($modifier);

    if ($expires === false) {
        throw new RuntimeException('Invalid TTL setting for scope: ' . $scope);
    }

    return $expires->format('Y-m-d H:i:s');
}

function ll_now(): string
{
    return gmdate('Y-m-d H:i:s');
}

function ll_self_path(): string
{
    $path = strtok((string) ($_SERVER['REQUEST_URI'] ?? '/'), '?');

    return ($path === false || $path === '') ? '/' : $path;
}

function ll_link_url(array $config, string $code): string
{
    $base = trim((string) ($config['base_url'] ?? ''));

    if ($base === '') {
        $scheme = ll_is_https() ? 'https' : 'http';
        $base = $scheme . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . ll_self_path();
    }

    return $base . (str_contains($base, '?') ? '&' : '?') . 'link=' . rawurlencode($code);
}

/* -------------------------------------------------------------------------
 * Rate limiting
 * ---------------------------------------------------------------------- */

/** HMAC of the visitor IP, so raw IPs are never stored. */
function ll_client_key(array $config): string
{
    $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');

    if (!empty($config['trust_proxy']) && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $ip = trim(explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR'])[0]);
    }

    return hash_hmac('sha256', $ip, (string) ($config['secret'] ?? ''));
}

function ll_too_many_attempts(PDO $pdo, array $config, string $action): bool
{
    $rule = $config['rate_limits'][$action] ?? null;

    if (!is_array($rule)) {
        return false;
    }

    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM link_locker_attempts
         WHERE client_key = :client_key AND action = :action AND attempted_at > :since'
    );
    $stmt->execute([
        'client_key' => ll_client_key($config),
        'action' => $action,
        'since' => gmdate('Y-m-d H:i:s', time() - (int) ($rule['window'] ?? 900)),
    ]);

    return (int) $stmt->fetchColumn() >= (int) ($rule['max'] ?? 10);
}

function ll_record_attempt(PDO $pdo, array $config, string $action): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO link_locker_attempts (client_key, action, attempted_at)
         VALUES (:client_key, :action, :attempted_at)'
    );
    $stmt->execute([
        'client_key' => ll_client_key($config),
        'action' => $action,
        'attempted_at' => ll_now(),
    ]);
}

/* -------------------------------------------------------------------------
 * Maintenance
 * ---------------------------------------------------------------------- */

/** Runs on roughly 1 in 100 requests. Use a cron job instead if you prefer. */
function ll_maybe_cleanup(PDO $pdo, int $chance = 100): void
{
    if (random_int(1, $chance) !== 1) {
        return;
    }

    try {
        $pdo->prepare('DELETE FROM link_locker_links WHERE expires_at <= :now')
            ->execute(['now' => ll_now()]);

        $pdo->prepare('DELETE FROM link_locker_attempts WHERE attempted_at < :cutoff')
            ->execute(['cutoff' => gmdate('Y-m-d H:i:s', time() - 86400)]);
    } catch (PDOException $e) {
        error_log('Link Locker cleanup error: ' . $e->getMessage());
    }
}
