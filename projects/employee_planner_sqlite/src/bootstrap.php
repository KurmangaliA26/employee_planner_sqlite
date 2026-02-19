<?php
declare(strict_types=1);

session_start();

function h(string $s): string { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }

function csrf_token(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}
function csrf_check(string $token): bool {
    return isset($_SESSION['csrf']) && hash_equals($_SESSION['csrf'], $token);
}

$baseDir = dirname(__DIR__);                 // корень проекта
$dataDir = $baseDir . '/data';
$dbPath  = $dataDir . '/database.sqlite';

if (!is_dir($dataDir)) {
    mkdir($dataDir, 0777, true);
}

try {
    $pdo = new PDO("sqlite:" . $dbPath, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
} catch (Throwable $e) {
    http_response_code(500);
    exit("SQLite не открылся. Проверь права на папку data.");
}

// SQLite настройки
$pdo->exec("PRAGMA foreign_keys = ON;");

// Таблица users
$pdo->exec("
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fio TEXT NOT NULL,
  login TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','employee')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
");

// Создаём админа, если его нет
$st = $pdo->prepare("SELECT id FROM users WHERE login = ?");
$st->execute(['admin']);
$adminExists = $st->fetchColumn();

if (!$adminExists) {
    $hash = password_hash('admin1234', PASSWORD_DEFAULT);
    $ins = $pdo->prepare("INSERT INTO users (fio, login, password_hash, role) VALUES (?,?,?,?)");
    $ins->execute(['Администратор', 'admin', $hash, 'admin']);
}
