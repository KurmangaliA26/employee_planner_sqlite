<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/bootstrap.php';

if (!empty($_SESSION['user_id'])) {
    if (($_SESSION['role'] ?? '') === 'admin') {
        header("Location: /employees.php");
        exit;
    }
    echo "Вы вошли как сотрудник. (Позже тут будет календарь/записи)";
    echo "<br><a href='/logout.php'>Выйти</a>";
    exit;
}

header("Location: /login.php");
exit;
