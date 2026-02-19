<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/bootstrap.php';

$err = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $login = trim((string)($_POST['login'] ?? ''));
    $pass  = (string)($_POST['password'] ?? '');

    $stmt = $pdo->prepare("SELECT id, fio, login, password_hash, role FROM users WHERE login = ?");
    $stmt->execute([$login]);
    $u = $stmt->fetch();

    if (!$u || !password_verify($pass, $u['password_hash'])) {
        $err = "Неверный логин или пароль.";
    } else {
        $_SESSION['user_id'] = (int)$u['id'];
        $_SESSION['role'] = (string)$u['role'];
        $_SESSION['fio']  = (string)$u['fio'];

        header("Location: /index.php");
        exit;
    }
}
?>
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Вход</title>
  <style>
    body{font-family:Arial; background:#f6f7fb; margin:0; padding:20px;}
    .card{max-width:420px; margin:60px auto; background:#fff; padding:18px; border-radius:14px; box-shadow:0 8px 24px rgba(0,0,0,.07);}
    input{width:100%; padding:10px 12px; border:1px solid #d7dbe7; border-radius:10px; margin-top:8px;}
    button{border:0; padding:10px 12px; border-radius:10px; width:100%; background:#3b5bff; color:#fff; cursor:pointer; margin-top:12px;}
    .err{background:#ffecec; color:#7a1515; padding:10px 12px; border-radius:10px; margin-bottom:10px;}
    .small{font-size:12px; color:#666; margin-top:10px;}
  </style>
</head>
<body>
  <div class="card">
    <h2 style="margin:0 0 12px;">Вход</h2>
    <?php if ($err): ?><div class="err"><?=h($err)?></div><?php endif; ?>

    <form method="post">
      <label>Логин</label>
      <input name="login" placeholder="admin" required>
      <label style="margin-top:10px; display:block;">Пароль</label>
      <input type="password" name="password" placeholder="admin1234" required>
      <button type="submit">Войти</button>
    </form>

    <div class="small">
      Тест админ: <b>admin</b> / <b>admin1234</b>
    </div>
  </div>
</body>
</html>
