<?php
declare(strict_types=1);
require_once __DIR__ . '/bootstrap.php';

if (empty($_SESSION['user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    header("Location: /login.php");
    exit;
}
