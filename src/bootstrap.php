<?php
declare(strict_types=1);

$configFile = dirname(__DIR__) . '/config/config.php';

if (!is_file($configFile)) {
    http_response_code(500);
    exit('Missing config/config.php. Copy config/config.example.php to config/config.php and edit it.');
}

/** @var array $config */
$config = require $configFile;

require __DIR__ . '/functions.php';

date_default_timezone_set('UTC');

ll_send_security_headers();
ll_enforce_allowed_host($config);
ll_start_session();

try {
    $pdo = ll_db($config);
} catch (PDOException $e) {
    error_log('Link Locker database connection error: ' . $e->getMessage());
    http_response_code(503);
    exit('The service is temporarily unavailable. Please try again later.');
}
