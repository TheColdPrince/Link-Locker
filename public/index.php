<?php
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';

/** @var array $config */
/** @var PDO $pdo */

$appName = (string) ($config['app_name'] ?? 'Link Locker');
$maxPasswordLength = (int) ($config['max_password_length'] ?? 128);
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$selfPath = ll_self_path();

$error = '';
$created = false;
$generatedLink = '';
$expiresLabel = '';
$showUnlock = false;
$unlockCode = '';
$isCreatePost = $method === 'POST' && isset($_POST['create_link']);
$isUnlockPost = $method === 'POST' && isset($_POST['unlock_link']);

$scope = ll_is_logged_in($config) ? 'member' : 'guest';

ll_maybe_cleanup($pdo);

if ($method === 'POST' && !ll_csrf_valid((string) ($_POST['csrf'] ?? ''))) {
    http_response_code(403);
    $error = 'Your session expired. Reload the page and try again.';

    if ($isUnlockPost) {
        $showUnlock = true;
        $unlockCode = ll_extract_code((string) ($_POST['short_code'] ?? ''));
    }
} elseif ($isCreatePost) {
    $url = ll_validate_url((string) ($_POST['original_url'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if ($url === null) {
        $error = 'Enter a valid http:// or https:// URL.';
    } elseif ($password === '') {
        $error = 'Password cannot be empty.';
    } elseif (strlen($password) > $maxPasswordLength) {
        $error = "Password is too long. Use {$maxPasswordLength} characters or fewer.";
    } else {
        try {
            if (ll_too_many_attempts($pdo, $config, 'create')) {
                http_response_code(429);
                $error = 'Too many links created from your network. Try again later.';
            } else {
                $code = ll_generate_code($pdo, (int) ($config['code_length'] ?? 10));
                $expiresAt = ll_expiry($config, $scope);

                $stmt = $pdo->prepare(
                    'INSERT INTO link_locker_links
                        (short_code, original_url, password_hash, scope, created_at, expires_at)
                     VALUES
                        (:short_code, :original_url, :password_hash, :scope, :created_at, :expires_at)'
                );
                $stmt->execute([
                    'short_code' => $code,
                    'original_url' => $url,
                    'password_hash' => password_hash($password, PASSWORD_DEFAULT),
                    'scope' => $scope,
                    'created_at' => ll_now(),
                    'expires_at' => $expiresAt,
                ]);

                ll_record_attempt($pdo, $config, 'create');

                $created = true;
                $generatedLink = ll_link_url($config, $code);
                $expiresLabel = (new DateTimeImmutable($expiresAt, new DateTimeZone('UTC')))
                    ->format('j M Y, H:i') . ' UTC';
            }
        } catch (Throwable $e) {
            error_log('Link Locker create error: ' . $e->getMessage());
            $error = 'Could not create the protected link. Try again later.';
        }
    }
} elseif ($isUnlockPost) {
    $unlockCode = ll_extract_code((string) ($_POST['short_code'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $showUnlock = true;

    if ($unlockCode === '') {
        $error = 'This protected link is invalid.';
    } elseif ($password === '') {
        $error = 'Enter the password.';
    } else {
        try {
            if (ll_too_many_attempts($pdo, $config, 'unlock')) {
                http_response_code(429);
                $error = 'Too many incorrect attempts. Wait a few minutes and try again.';
            } else {
                $stmt = $pdo->prepare(
                    'SELECT original_url, password_hash
                     FROM link_locker_links
                     WHERE short_code = :short_code AND expires_at > :now
                     LIMIT 1'
                );
                $stmt->execute(['short_code' => $unlockCode, 'now' => ll_now()]);
                $link = $stmt->fetch();

                // Verify against a throwaway hash when the link is missing so
                // response time doesn't reveal whether a code exists.
                $hash = $link ? (string) $link['password_hash'] : password_hash(random_bytes(16), PASSWORD_DEFAULT);
                $passwordOk = password_verify($password, $hash);

                if (!$link || !$passwordOk) {
                    ll_record_attempt($pdo, $config, 'unlock');
                    $error = 'Incorrect password, or this link has expired.';
                } else {
                    $target = ll_validate_url((string) $link['original_url']);

                    if ($target === null) {
                        error_log('Link Locker blocked invalid stored URL for code: ' . $unlockCode);
                        $error = 'This link is no longer available.';
                    } else {
                        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
                            $pdo->prepare('UPDATE link_locker_links SET password_hash = :h WHERE short_code = :c')
                                ->execute(['h' => password_hash($password, PASSWORD_DEFAULT), 'c' => $unlockCode]);
                        }

                        $pdo->prepare('UPDATE link_locker_links SET open_count = open_count + 1 WHERE short_code = :c')
                            ->execute(['c' => $unlockCode]);

                        header('Location: ' . $target, true, 302);
                        exit();
                    }
                }
            }
        } catch (Throwable $e) {
            error_log('Link Locker unlock error: ' . $e->getMessage());
            $error = 'Could not unlock this link right now. Try again later.';
        }
    }
} elseif (isset($_GET['link'])) {
    // No database lookup here: the unlock form looks the same for every code,
    // so visitors can't probe which codes exist.
    $unlockCode = ll_extract_code((string) $_GET['link']);

    if ($unlockCode === '') {
        $error = 'This protected link address is invalid.';
    } else {
        $showUnlock = true;
    }
}

$csrf = ll_csrf_token();
$qrLink = ($created && !empty($config['qr_url']))
    ? sprintf((string) $config['qr_url'], rawurlencode($generatedLink))
    : '';

$eyeIcons = <<<'SVG'
<svg class="eye-open" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.1 12s3.6-7 9.9-7 9.9 7 9.9 7-3.6 7-9.9 7-9.9-7-9.9-7Z"/><circle cx="12" cy="12" r="3"/></svg>
<svg class="eye-closed is-hidden" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m3 3 18 18"/><path d="M10.6 10.6a2 2 0 0 0 2.8 2.8"/><path d="M9.4 5.2A10.8 10.8 0 0 1 12 5c6.3 0 9.9 7 9.9 7a16.8 16.8 0 0 1-2.1 3.1"/><path d="M6.2 6.2C3.5 8.1 2.1 12 2.1 12s3.6 7 9.9 7c1.5 0 2.9-.4 4.1-1"/></svg>
SVG;

$lockIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="color-scheme" content="dark">
    <meta name="robots" content="<?= $showUnlock ? 'noindex,nofollow' : 'index,follow'; ?>">
    <title><?= e($showUnlock ? 'Unlock link | ' . $appName : $appName); ?></title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
    <div class="bg-blobs" aria-hidden="true">
        <div class="blob blob-1"></div>
        <div class="blob blob-2"></div>
        <div class="blob blob-3"></div>
    </div>

    <header class="app-header">
        <a href="<?= e($selfPath); ?>" class="brand-link"><?= e($appName); ?></a>
    </header>

    <main>
    <?php if ($showUnlock): ?>
        <div class="single-workspace">
            <section class="card unlock-card">
                <div class="unlock-icon" aria-hidden="true"><?= $lockIcon; ?></div>
                <h1 class="card-heading">Unlock protected link</h1>
                <p class="card-subtitle">Enter the password to continue to the destination.</p>

                <?php if ($error !== ''): ?>
                    <div class="message error" role="alert"><?= e($error); ?></div>
                <?php endif; ?>

                <form action="<?= e($selfPath); ?>" method="POST" autocomplete="off">
                    <input type="hidden" name="csrf" value="<?= e($csrf); ?>">
                    <input type="hidden" name="short_code" value="<?= e($unlockCode); ?>">

                    <div class="form-group">
                        <label for="unlock-password">Password</label>
                        <div class="input-shell">
                            <input type="password" id="unlock-password" name="password" class="input-field has-action"
                                   required maxlength="<?= $maxPasswordLength; ?>" autocomplete="current-password" autofocus>
                            <button type="button" class="field-action password-toggle" aria-label="Show password" data-target="unlock-password"><?= $eyeIcons; ?></button>
                        </div>
                    </div>

                    <button type="submit" name="unlock_link" value="1" class="btn btn-primary"><?= $lockIcon; ?> Unlock link</button>
                </form>

                <p class="footer-note">The destination stays hidden until the correct password is entered.</p>
            </section>
        </div>
    <?php else: ?>
        <section class="page-intro">
            <h1>Protect a link.</h1>
            <p>Create a password-protected link without exposing the original destination.</p>
        </section>

        <?php if ($error !== '' && !$isCreatePost): ?>
            <div class="message error" role="alert"><?= e($error); ?></div>
        <?php endif; ?>

        <div class="workspace">
            <section class="card guide-card">
                <h2 class="card-heading">How it works</h2>
                <p class="card-subtitle">Paste, protect, and share.</p>
                <ol class="guide-stack">
                    <li class="guide-item"><span class="guide-number">1</span><div><h3>Paste the link</h3><p>Enter the page people should reach after they unlock it.</p></div></li>
                    <li class="guide-item"><span class="guide-number">2</span><div><h3>Set a password</h3><p>Choose the password visitors must enter first.</p></div></li>
                    <li class="guide-item"><span class="guide-number">3</span><div><h3>Copy and share</h3><p>Send the new link. Visitors enter the password, then continue to your page.</p></div></li>
                </ol>
            </section>

            <section class="card editor-card">
                <h2 class="card-heading">Create a protected link</h2>

                <?php if ($error !== '' && $isCreatePost): ?>
                    <div class="message error" role="alert"><?= e($error); ?></div>
                <?php endif; ?>

                <?php if ($created): ?>
                    <div class="success-check" role="status" aria-label="Protected link created">
                        <svg viewBox="0 0 36 36" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="18" cy="18" r="12"/><path d="m12.5 18.3 3.6 3.6 7.6-8"/></svg>
                    </div>

                    <div class="generated-card">
                        <p class="generated-label">Your protected link</p>
                        <div class="generated-link-row">
                            <a class="generated-link" id="generated-link" href="<?= e($generatedLink); ?>" target="_blank" rel="noopener noreferrer"><?= e($generatedLink); ?></a>
                            <button type="button" class="copy-btn" id="copy-btn" aria-label="Copy protected link">
                                <svg class="copy-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/></svg>
                                <svg class="check-icon is-hidden" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12 4 4L19 6"/></svg>
                            </button>
                        </div>
                        <p class="helper-text">Expires <?= e($expiresLabel); ?></p>
                    </div>

                    <div class="button-stack">
                        <?php if ($qrLink !== ''): ?>
                            <a href="<?= e($qrLink); ?>" class="btn btn-primary" target="_blank" rel="noopener noreferrer">Generate QR code</a>
                        <?php endif; ?>
                        <a href="<?= e($selfPath); ?>" class="btn btn-secondary">Create another link</a>
                    </div>
                <?php else: ?>
                    <form action="<?= e($selfPath); ?>" method="POST" autocomplete="off">
                        <input type="hidden" name="csrf" value="<?= e($csrf); ?>">

                        <div class="form-group">
                            <label for="original_url">URL to protect</label>
                            <input type="url" id="original_url" name="original_url" class="input-field"
                                   placeholder="https://example.com/private-page" required inputmode="url" maxlength="2048"
                                   value="<?= e((string) ($_POST['original_url'] ?? '')); ?>">
                        </div>

                        <div class="form-group">
                            <label for="password">Password</label>
                            <div class="input-shell">
                                <input type="password" id="password" name="password" class="input-field has-action"
                                       required maxlength="<?= $maxPasswordLength; ?>" autocomplete="new-password">
                                <button type="button" class="field-action password-toggle" aria-label="Show password" data-target="password"><?= $eyeIcons; ?></button>
                            </div>
                        </div>

                        <button type="submit" name="create_link" value="1" class="btn btn-primary"><?= $lockIcon; ?> Protect link</button>
                    </form>
                <?php endif; ?>
            </section>
        </div>
    <?php endif; ?>
    </main>

    <script src="assets/app.js" defer></script>
</body>
</html>
