<?php
// newsletter.php
// Speichert Newsletter-Anmeldungen in _not_for_deploy/kunden.csv

// SQLite-Datenbank (Pfad ggf. anpassen)
$dbFile = __DIR__ . '/_not_for_deploy/newsletter.sqlite';

// Fehlerausgabe aktivieren
ini_set('display_errors', 1);
ini_set('display_startup_errors', 1);
error_reporting(E_ALL);

// Nur POST-Anfragen akzeptieren
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Felder holen und bereinigen
    $email = isset($_POST['email']) ? strtolower(trim($_POST['email'])) : '';
    $vorname = isset($_POST['vorname']) ? trim($_POST['vorname']) : '';
    $nachname = isset($_POST['nachname']) ? trim($_POST['nachname']) : '';

    // Einfache Validierung
    if (filter_var($email, FILTER_VALIDATE_EMAIL) && $vorname && $nachname) {
        try {
            $db = new SQLite3($dbFile);
            // Tabelle anlegen, falls sie nicht existiert
            $db->exec('CREATE TABLE IF NOT EXISTS newsletter (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                vorname TEXT,
                nachname TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )');

            // Dublettenprüfung: existiert E-Mail schon?
            $stmt = $db->prepare('SELECT COUNT(*) as cnt FROM newsletter WHERE email = :email');
            $stmt->bindValue(':email', $email, SQLITE3_TEXT);
            $result = $stmt->execute();
            $row = $result->fetchArray(SQLITE3_ASSOC);
            if ($row && $row['cnt'] > 0) {
                // Bereits angemeldet
                if (!empty($_SERVER['HTTP_X_REQUESTED_WITH'])) {
                    header('Content-Type: application/json');
                    echo json_encode(['already' => true]);
                } else {
                    echo '<p>Sie sind bereits angemeldet.</p>';
                }
                exit;
            }

            // Eintrag speichern
            $stmt = $db->prepare('INSERT INTO newsletter (email, vorname, nachname) VALUES (:email, :vorname, :nachname)');
            $stmt->bindValue(':email', $email, SQLITE3_TEXT);
            $stmt->bindValue(':vorname', $vorname, SQLITE3_TEXT);
            $stmt->bindValue(':nachname', $nachname, SQLITE3_TEXT);
            $stmt->execute();

            // Bestätigungs-E-Mail versenden
            $betreff = 'Ihre Newsletter-Anmeldung bei Weingut Kafka';
            $from = 'info@weingutkafka.com'; // Absenderadresse ggf. anpassen
            $headers = "From: Weingut Kafka <{$from}>\r\n";
            $headers .= "Reply-To: {$from}\r\n";
            $headers .= "MIME-Version: 1.0\r\n";
            $headers .= "Content-Type: text/html; charset=UTF-8\r\n";

            $mailtext = "<html><body style='font-family:sans-serif;'>"
                . "<h2>Willkommen beim Weingut Kafka Newsletter!</h2>"
                . "<p>Hallo " . htmlspecialchars($vorname) . " " . htmlspecialchars($nachname) . ",</p>"
                . "<p>Sie haben sich erfolgreich für unseren Newsletter angemeldet.</p>"
                . "<p><strong>Ihr Rabattcode: <span style='color:#b98c5c;'>WEIN15</span></strong></p>"
                . "<p>Bestellen Sie in unserem Shop-Warenkorb die Produkte Ihrer Wahl.<br>"
                . "Fügen Sie im Shopify-Checkout den Rabattcode <strong>WEIN15</strong> hinzu und Sie sparen einmalig 15%!</p>"
                . "<hr style='margin:2em 0;'>"
                . "<p>Herzliche Grüße<br>Weingut Kafka</p>"
                . "</body></html>";

            // Versand versuchen
            $mailSent = mail($email, $betreff, $mailtext, $headers);
            // Optional: Fehler loggen (aber Anmeldung trotzdem als erfolgreich behandeln)
            if (!$mailSent) {
                error_log('Newsletter-Bestätigung konnte nicht an ' . $email . ' gesendet werden.');
            }

            // Erfolgsmeldung (AJAX oder klassisch)
            if (!empty($_SERVER['HTTP_X_REQUESTED_WITH'])) {
                header('Content-Type: application/json');
                echo json_encode(['success' => true, 'mail' => $mailSent]);
            } else {
                echo '<p>Danke für Ihre Anmeldung!</p>';
            }
            $db->close();
        } catch (Exception $e) {
            http_response_code(500);
            echo 'Fehler: ' . htmlspecialchars($e->getMessage());
        }
        exit;
    } else {
        http_response_code(400);
        echo 'Ungültige Eingaben.';
        exit;
    }
}
// Falls GET: nichts tun oder Info anzeigen
http_response_code(405);
echo 'Nur POST erlaubt.';
