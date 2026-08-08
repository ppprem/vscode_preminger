<?php
declare(strict_types=1);

$dbFile = __DIR__ . '/_not_for_deploy/newsletter.sqlite';
$baseUrl = rtrim((string) (getenv('NEWSLETTER_BASE_URL') ?: 'https://weingutkafka.com'), '/');
$fromEmail = (string) (getenv('NEWSLETTER_FROM_EMAIL') ?: 'info@weingutkafka.com');
$turnstileSecret = (string) (getenv('TURNSTILE_SECRET_KEY') ?: '');
$turnstileRequired = (getenv('NEWSLETTER_REQUIRE_CAPTCHA') ?: '1') !== '0';
$newsletterEnabled = (getenv('NEWSLETTER_ENABLED') ?: '0') === '1';

ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');

function isAjaxRequest(): bool
{
    return isset($_SERVER['HTTP_X_REQUESTED_WITH'])
        && strtolower((string) $_SERVER['HTTP_X_REQUESTED_WITH']) === 'xmlhttprequest';
}

function jsonResponse(array $data, int $statusCode = 200): void
{
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=UTF-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function htmlResponse(string $title, string $message, int $statusCode = 200): void
{
    http_response_code($statusCode);
    header('Content-Type: text/html; charset=UTF-8');
    echo '<!DOCTYPE html><html lang="de"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">'
        . '<title>' . htmlspecialchars($title, ENT_QUOTES, 'UTF-8') . '</title></head><body style="font-family:Manrope,Arial,sans-serif;background:#fff7f2;color:#3a2b21;padding:32px;">'
        . '<div style="max-width:640px;margin:0 auto;background:#fff;border:1px solid #f3e6da;border-radius:14px;padding:24px;">'
        . '<h1 style="margin-top:0;color:#7c5c3e;">' . htmlspecialchars($title, ENT_QUOTES, 'UTF-8') . '</h1>'
        . '<p style="line-height:1.6;">' . htmlspecialchars($message, ENT_QUOTES, 'UTF-8') . '</p>'
        . '<p><a href="/" style="color:#7c5c3e;">Zur Startseite</a></p>'
        . '</div></body></html>';
    exit;
}

function respond(array $payload, int $statusCode = 200): void
{
    if (isAjaxRequest()) {
        jsonResponse($payload, $statusCode);
    }

    $title = 'Newsletter Anmeldung';
    $message = 'Bitte prüfen Sie Ihr Postfach.';

    if (!empty($payload['already'])) {
        $message = 'Sie sind bereits zum Newsletter angemeldet.';
    } elseif (!empty($payload['pending'])) {
        $message = 'Fast geschafft. Bitte bestätigen Sie Ihre Anmeldung über den Link in Ihrer E-Mail.';
    } elseif (!empty($payload['error'])) {
        $message = (string) $payload['error'];
    }

    htmlResponse($title, $message, $statusCode);
}

function getClientIp(): string
{
    $candidates = [
        'HTTP_CF_CONNECTING_IP',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_REAL_IP',
        'REMOTE_ADDR',
    ];

    foreach ($candidates as $key) {
        if (empty($_SERVER[$key])) {
            continue;
        }
        $raw = trim((string) $_SERVER[$key]);
        if ($raw === '') {
            continue;
        }
        $ip = explode(',', $raw)[0];
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP)) {
            return $ip;
        }
    }

    return '0.0.0.0';
}

function ensureColumn(SQLite3 $db, string $table, string $column, string $sql): void
{
    $res = $db->query("PRAGMA table_info($table)");
    while ($row = $res->fetchArray(SQLITE3_ASSOC)) {
        if (($row['name'] ?? '') === $column) {
            return;
        }
    }
    $db->exec("ALTER TABLE $table ADD COLUMN $sql");
}

function openDb(string $dbFile): SQLite3
{
    $db = new SQLite3($dbFile);
    $db->busyTimeout(5000);

    $db->exec('CREATE TABLE IF NOT EXISTS newsletter (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        vorname TEXT,
        nachname TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )');

    ensureColumn($db, 'newsletter', 'status', "status TEXT NOT NULL DEFAULT 'pending'");
    ensureColumn($db, 'newsletter', 'verify_token', 'verify_token TEXT');
    ensureColumn($db, 'newsletter', 'verify_token_expires_at', 'verify_token_expires_at DATETIME');
    ensureColumn($db, 'newsletter', 'confirmed_at', 'confirmed_at DATETIME');
    ensureColumn($db, 'newsletter', 'ip_address', 'ip_address TEXT');
    ensureColumn($db, 'newsletter', 'user_agent', 'user_agent TEXT');
    ensureColumn($db, 'newsletter', 'last_email_sent_at', 'last_email_sent_at DATETIME');

    $db->exec('CREATE INDEX IF NOT EXISTS idx_newsletter_email ON newsletter(email)');
    $db->exec('CREATE INDEX IF NOT EXISTS idx_newsletter_token ON newsletter(verify_token)');

    $db->exec('CREATE TABLE IF NOT EXISTS newsletter_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT NOT NULL,
        email TEXT,
        outcome TEXT NOT NULL,
        reason TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )');
    $db->exec('CREATE INDEX IF NOT EXISTS idx_newsletter_attempts_ip_time ON newsletter_attempts(ip_address, created_at)');

    return $db;
}

function recordAttempt(SQLite3 $db, string $ip, string $email, string $outcome, string $reason = ''): void
{
    $stmt = $db->prepare('INSERT INTO newsletter_attempts (ip_address, email, outcome, reason) VALUES (:ip, :email, :outcome, :reason)');
    $stmt->bindValue(':ip', $ip, SQLITE3_TEXT);
    $stmt->bindValue(':email', $email, SQLITE3_TEXT);
    $stmt->bindValue(':outcome', $outcome, SQLITE3_TEXT);
    $stmt->bindValue(':reason', $reason, SQLITE3_TEXT);
    $stmt->execute();
}

function exceedsRateLimit(SQLite3 $db, string $ip): bool
{
    $stmt10m = $db->prepare("SELECT COUNT(*) AS cnt FROM newsletter_attempts WHERE ip_address = :ip AND created_at >= datetime('now', '-10 minutes')");
    $stmt10m->bindValue(':ip', $ip, SQLITE3_TEXT);
    $res10m = $stmt10m->execute()->fetchArray(SQLITE3_ASSOC);
    $count10m = (int) ($res10m['cnt'] ?? 0);

    if ($count10m >= 5) {
        return true;
    }

    $stmt24h = $db->prepare("SELECT COUNT(*) AS cnt FROM newsletter_attempts WHERE ip_address = :ip AND created_at >= datetime('now', '-24 hours')");
    $stmt24h->bindValue(':ip', $ip, SQLITE3_TEXT);
    $res24h = $stmt24h->execute()->fetchArray(SQLITE3_ASSOC);
    $count24h = (int) ($res24h['cnt'] ?? 0);

    return $count24h >= 30;
}

function verifyTurnstile(string $token, string $secret, string $ip): bool
{
    if ($token === '' || $secret === '') {
        return false;
    }

    $postData = http_build_query([
        'secret' => $secret,
        'response' => $token,
        'remoteip' => $ip,
    ]);

    $context = stream_context_create([
        'http' => [
            'method' => 'POST',
            'header' => "Content-Type: application/x-www-form-urlencoded\r\n",
            'content' => $postData,
            'timeout' => 8,
        ],
    ]);

    $response = @file_get_contents('https://challenges.cloudflare.com/turnstile/v0/siteverify', false, $context);
    if ($response === false) {
        return false;
    }

    $decoded = json_decode($response, true);
    return is_array($decoded) && !empty($decoded['success']);
}

function createMailHeaders(string $fromEmail): string
{
    $headers = "From: Weingut Kafka <{$fromEmail}>\r\n";
    $headers .= "Reply-To: {$fromEmail}\r\n";
    $headers .= "MIME-Version: 1.0\r\n";
    $headers .= "Content-Type: text/html; charset=UTF-8\r\n";
    return $headers;
}

function sendVerificationMail(string $email, string $vorname, string $nachname, string $verifyLink, string $fromEmail): bool
{
    $subject = 'Bitte bestätigen Sie Ihre Newsletter-Anmeldung';
    $headers = createMailHeaders($fromEmail);

    $mailBody = "<html><body style='font-family:sans-serif;'>"
        . "<h2>Fast geschafft.</h2>"
        . "<p>Hallo " . htmlspecialchars(trim($vorname . ' ' . $nachname), ENT_QUOTES, 'UTF-8') . ",</p>"
        . "<p>bitte bestätigen Sie Ihre Newsletter-Anmeldung mit einem Klick auf den folgenden Link:</p>"
        . "<p><a href='" . htmlspecialchars($verifyLink, ENT_QUOTES, 'UTF-8') . "' style='display:inline-block;padding:10px 16px;background:#7c5c3e;color:#fff;text-decoration:none;border-radius:8px;'>Anmeldung bestätigen</a></p>"
        . "<p>Der Link ist 24 Stunden gültig.</p>"
        . "<p>Falls Sie diese Anmeldung nicht durchgeführt haben, ignorieren Sie diese Nachricht einfach.</p>"
        . "<hr style='margin:2em 0;'>"
        . "<p>Herzliche Grüße<br>Weingut Kafka</p>"
        . "</body></html>";

    return mail($email, $subject, $mailBody, $headers);
}

function sendWelcomeMail(string $email, string $vorname, string $nachname, string $fromEmail): bool
{
    $subject = 'Ihre Newsletter-Anmeldung bei Weingut Kafka';
    $headers = createMailHeaders($fromEmail);

    $mailBody = "<html><body style='font-family:sans-serif;'>"
        . "<h2>Willkommen beim Weingut Kafka Newsletter.</h2>"
        . "<p>Hallo " . htmlspecialchars(trim($vorname . ' ' . $nachname), ENT_QUOTES, 'UTF-8') . ",</p>"
        . "<p>vielen Dank für Ihre Bestätigung.</p>"
        . "<p><strong>Ihr Rabattcode: <span style='color:#b98c5c;'>WEIN15</span></strong></p>"
        . "<p>Bestellen Sie in unserem Shop-Warenkorb die Produkte Ihrer Wahl.<br>"
        . "Fügen Sie im Shopify-Checkout den Rabattcode <strong>WEIN15</strong> hinzu und Sie sparen einmalig 15%.</p>"
        . "<hr style='margin:2em 0;'>"
        . "<p>Herzliche Grüße<br>Weingut Kafka</p>"
        . "</body></html>";

    return mail($email, $subject, $mailBody, $headers);
}

function handleVerify(SQLite3 $db, string $token, string $email, string $fromEmail): void
{
    if ($token === '' || strlen($token) < 20 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        htmlResponse('Link ungültig', 'Der Bestätigungslink ist ungültig oder unvollständig.', 400);
    }

    $stmt = $db->prepare('SELECT id, email, vorname, nachname, status, verify_token_expires_at FROM newsletter WHERE email = :email AND verify_token = :token LIMIT 1');
    $stmt->bindValue(':email', strtolower($email), SQLITE3_TEXT);
    $stmt->bindValue(':token', $token, SQLITE3_TEXT);
    $row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);

    if (!$row) {
        htmlResponse('Link ungültig', 'Der Bestätigungslink wurde nicht gefunden oder ist bereits verbraucht.', 400);
    }

    if (($row['status'] ?? '') === 'confirmed') {
        htmlResponse('Bereits bestätigt', 'Diese E-Mail-Adresse ist bereits bestätigt.', 200);
    }

    $expiresAt = (string) ($row['verify_token_expires_at'] ?? '');
    $expiresTs = strtotime($expiresAt);
    if ($expiresTs === false || $expiresTs < time()) {
        htmlResponse('Link abgelaufen', 'Der Bestätigungslink ist abgelaufen. Bitte melden Sie sich erneut an.', 410);
    }

    $update = $db->prepare("UPDATE newsletter
        SET status = 'confirmed',
            confirmed_at = CURRENT_TIMESTAMP,
            verify_token = NULL,
            verify_token_expires_at = NULL
        WHERE id = :id");
    $update->bindValue(':id', (int) $row['id'], SQLITE3_INTEGER);
    $update->execute();

    $sent = sendWelcomeMail((string) $row['email'], (string) ($row['vorname'] ?? ''), (string) ($row['nachname'] ?? ''), $fromEmail);
    if (!$sent) {
        error_log('Newsletter-Welcome-Mail konnte nicht an ' . (string) $row['email'] . ' gesendet werden.');
    }

    htmlResponse('Anmeldung bestätigt', 'Vielen Dank. Ihre Newsletter-Anmeldung wurde bestätigt.', 200);
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if (!$newsletterEnabled) {
    $message = 'Newsletter-Anmeldung ist derzeit deaktiviert.';

    if ($method === 'POST') {
        respond(['error' => $message], 503);
    }

    htmlResponse('Newsletter deaktiviert', $message, 503);
}

try {
    $db = openDb($dbFile);
} catch (Throwable $e) {
    error_log('Newsletter DB Fehler: ' . $e->getMessage());
    respond(['error' => 'Dienst vorübergehend nicht verfügbar.'], 503);
}

if ($method === 'GET' && isset($_GET['verify'])) {
    handleVerify(
        $db,
        trim((string) ($_GET['verify'] ?? '')),
        strtolower(trim((string) ($_GET['email'] ?? ''))),
        $fromEmail
    );
}

if ($method !== 'POST') {
    respond(['error' => 'Nur POST erlaubt.'], 405);
}

$email = strtolower(trim((string) ($_POST['email'] ?? '')));
$vorname = trim((string) ($_POST['vorname'] ?? ''));
$nachname = trim((string) ($_POST['nachname'] ?? ''));
$honeypot = trim((string) ($_POST['website'] ?? ''));
$formStartedAt = (int) ($_POST['form_started_at'] ?? 0);
$turnstileToken = trim((string) ($_POST['cf-turnstile-response'] ?? ''));
$ip = getClientIp();
$userAgent = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 500);
$nowMs = (int) floor(microtime(true) * 1000);

if (exceedsRateLimit($db, $ip)) {
    recordAttempt($db, $ip, $email, 'blocked', 'rate_limited');
    respond(['error' => 'Zu viele Anfragen. Bitte später erneut versuchen.'], 429);
}

if ($honeypot !== '') {
    recordAttempt($db, $ip, $email, 'blocked', 'honeypot');
    respond(['pending' => true, 'status' => 'pending_confirmation'], 200);
}

if ($formStartedAt <= 0 || ($nowMs - $formStartedAt) < 3000) {
    recordAttempt($db, $ip, $email, 'blocked', 'too_fast');
    respond(['error' => 'Anfrage wurde aus Sicherheitsgründen abgelehnt.'], 400);
}

if (!filter_var($email, FILTER_VALIDATE_EMAIL) || $vorname === '' || $nachname === '') {
    recordAttempt($db, $ip, $email, 'blocked', 'invalid_input');
    respond(['error' => 'Ungültige Eingaben.'], 400);
}

if (strlen($vorname) > 100 || strlen($nachname) > 100 || strlen($email) > 254) {
    recordAttempt($db, $ip, $email, 'blocked', 'input_too_long');
    respond(['error' => 'Ungültige Eingaben.'], 400);
}

if ($turnstileRequired) {
    if ($turnstileSecret === '') {
        error_log('TURNSTILE_SECRET_KEY ist nicht gesetzt.');
        respond(['error' => 'Sicherheitsdienst ist nicht konfiguriert.'], 503);
    }

    if (!verifyTurnstile($turnstileToken, $turnstileSecret, $ip)) {
        recordAttempt($db, $ip, $email, 'blocked', 'captcha_failed');
        respond(['error' => 'Sicherheitsprüfung fehlgeschlagen.'], 400);
    }
}

$existingStmt = $db->prepare('SELECT id, status, last_email_sent_at FROM newsletter WHERE email = :email LIMIT 1');
$existingStmt->bindValue(':email', $email, SQLITE3_TEXT);
$existing = $existingStmt->execute()->fetchArray(SQLITE3_ASSOC);

if ($existing && ($existing['status'] ?? '') === 'confirmed') {
    recordAttempt($db, $ip, $email, 'accepted', 'already_confirmed');
    respond(['already' => true, 'status' => 'already_confirmed'], 200);
}

$resendAllowed = true;
if ($existing && !empty($existing['last_email_sent_at'])) {
    $lastSentTs = strtotime((string) $existing['last_email_sent_at']);
    $resendAllowed = $lastSentTs === false || (time() - $lastSentTs) >= 900;
}

if ($existing && !$resendAllowed) {
    recordAttempt($db, $ip, $email, 'accepted', 'pending_cooldown');
    respond(['pending' => true, 'status' => 'pending_confirmation'], 200);
}

$verifyToken = bin2hex(random_bytes(32));
$verifyUrl = $baseUrl . '/newsletter.php?verify=' . urlencode($verifyToken) . '&email=' . urlencode($email);

if ($existing) {
    $update = $db->prepare("UPDATE newsletter SET
        vorname = :vorname,
        nachname = :nachname,
        status = 'pending',
        verify_token = :verify_token,
        verify_token_expires_at = datetime('now', '+24 hours'),
        ip_address = :ip,
        user_agent = :user_agent,
        last_email_sent_at = CURRENT_TIMESTAMP
        WHERE id = :id");
    $update->bindValue(':id', (int) $existing['id'], SQLITE3_INTEGER);
    $update->bindValue(':vorname', $vorname, SQLITE3_TEXT);
    $update->bindValue(':nachname', $nachname, SQLITE3_TEXT);
    $update->bindValue(':verify_token', $verifyToken, SQLITE3_TEXT);
    $update->bindValue(':ip', $ip, SQLITE3_TEXT);
    $update->bindValue(':user_agent', $userAgent, SQLITE3_TEXT);
    $update->execute();
} else {
    $insert = $db->prepare("INSERT INTO newsletter
        (email, vorname, nachname, status, verify_token, verify_token_expires_at, ip_address, user_agent, last_email_sent_at)
        VALUES
        (:email, :vorname, :nachname, 'pending', :verify_token, datetime('now', '+24 hours'), :ip, :user_agent, CURRENT_TIMESTAMP)");
    $insert->bindValue(':email', $email, SQLITE3_TEXT);
    $insert->bindValue(':vorname', $vorname, SQLITE3_TEXT);
    $insert->bindValue(':nachname', $nachname, SQLITE3_TEXT);
    $insert->bindValue(':verify_token', $verifyToken, SQLITE3_TEXT);
    $insert->bindValue(':ip', $ip, SQLITE3_TEXT);
    $insert->bindValue(':user_agent', $userAgent, SQLITE3_TEXT);
    $insert->execute();
}

$mailSent = sendVerificationMail($email, $vorname, $nachname, $verifyUrl, $fromEmail);
if (!$mailSent) {
    recordAttempt($db, $ip, $email, 'blocked', 'mail_send_failed');
    error_log('Newsletter-DOI-Mail konnte nicht an ' . $email . ' gesendet werden.');
    respond(['error' => 'Bestätigungs-E-Mail konnte nicht gesendet werden. Bitte später erneut versuchen.'], 500);
}

recordAttempt($db, $ip, $email, 'accepted', 'pending_confirmation');
respond(['pending' => true, 'status' => 'pending_confirmation'], 200);
