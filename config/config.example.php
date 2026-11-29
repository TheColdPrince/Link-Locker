<?php
declare(strict_types=1);

/*
 * Copy this file to config/config.php and edit the values.
 * config/config.php is listed in .gitignore, so your secrets never get committed.
 */

return [
    // Name shown in the page header and <title>.
    'app_name' => 'Link Locker',

    // Public URL of public/index.php, used to build the shareable links.
    // Leave empty ('') to detect it from the current request.
    'base_url' => 'https://example.com/link',

    // Hostnames allowed to serve this app. Requests for any other Host header
    // are rejected. Use [] to allow every host (not recommended in production).
    'allowed_hosts' => ['example.com', 'www.example.com', 'localhost', '127.0.0.1', '::1'],

    'db' => [
        'dsn'  => 'mysql:host=127.0.0.1;dbname=link_locker;charset=utf8mb4',
        'user' => 'link_locker',
        'pass' => 'change-me',
    ],

    // Long random string. Used to hash visitor IPs for rate limiting so raw IPs
    // are never stored. Generate one with: php -r "echo bin2hex(random_bytes(32));"
    'secret' => 'change-me-to-a-long-random-string',

    // Length of the random part of each link (alphabet of 56 characters).
    // 10 characters is roughly 58 bits of randomness.
    'code_length' => 10,

    // How long links live. Any PHP DateTime::modify() string works.
    'ttl' => [
        'guest'  => '+1 month',
        'member' => '+3 months',
    ],

    // Optional: a callable that returns true when the visitor is signed in.
    // Signed-in visitors get the 'member' TTL. Example:
    //   'auth' => static function (): bool {
    //       return !empty($_SESSION['user_id']);
    //   },
    'auth' => null,

    // Attempts allowed per visitor within the window (seconds).
    'rate_limits' => [
        'unlock' => ['max' => 10, 'window' => 900],   // failed password attempts
        'create' => ['max' => 20, 'window' => 3600],  // links created
    ],

    'max_password_length' => 128,

    // Optional "Generate QR code" button. %s is replaced with the URL-encoded
    // protected link. Example: 'https://example.com/qr?data=%s'. null hides it.
    'qr_url' => null,

    // Set to true only if the app runs behind a reverse proxy you control that
    // sets X-Forwarded-For. Otherwise visitors could spoof their IP.
    'trust_proxy' => false,
];
