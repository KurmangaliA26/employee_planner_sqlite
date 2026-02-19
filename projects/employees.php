<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/auth_admin.php';

$errors = [];
$success = "";

function valid_role(string $role): bool {
    return in_array($role, ['admin', 'employee'], true);
}

// DELETE
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'delete') {
    $id = (int)($_POST['id'] ?? 0);
    $token = (string)($_POST['csrf'] ?? '');

    if (!csrf_check($token)) $errors[] = "CSRF токен неверный.";
    elseif ($id <= 0) $errors[] = "Неверный ID.";
    elseif ($id === (int)$_SESSION['user_id']) $errors[] = "Нельзя удалить самого себя.";
    else {
        $pdo->prepare("DELETE FROM users WHERE id=?")->execute([$id]);
        $success = "Сотрудник удалён.";
    }
}

// ADD / UPDATE
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'save') {
    $token = (string)($_POST['csrf'] ?? '');
    if (!csrf_check($token)) {
        $errors[] = "CSRF токен неверный.";
    } else {
        $id    = (int)($_POST['id'] ?? 0);
        $fio   = trim((string)($_POST['fio'] ?? ''));
        $login = trim((string)($_POST['login'] ?? ''));
        $pass  = (string)($_POST['password'] ?? '');
        $role  = (string)($_POST['role'] ?? 'employee');

        if ($fio === '' || mb_strlen($fio) < 3) $errors[] = "ФИО: минимум 3 символа.";
        if ($login === '' || mb_strlen($login) < 3) $errors[] = "Логин: минимум 3 символа.";
        if (!valid_role($role)) $errors[] = "Роль неверная.";

        // уникальность логина
        if (!$errors) {
            if ($id === 0) {
                $st = $pdo->prepare("SELECT id FROM users WHERE login=?");
                $st->execute([$login]);
                if ($st->fetch()) $errors[] = "Логин уже занят.";
            } else {
                $st = $pdo->prepare("SELECT id FROM users WHERE login=? AND id<>?");
                $st->execute([$login, $id]);
                if ($st->fetch()) $errors[] = "Логин уже занят.";
            }
        }

        // пароль обязателен при добавлении
        if ($id === 0 && (trim($pass) === '' || mb_strlen($pass) < 4)) {
            $errors[] = "Пароль: минимум 4 символа.";
        }

        if (!$errors) {
            if ($id === 0) {
                $hash = password_hash($pass, PASSWORD_DEFAULT);
                $pdo->prepare("INSERT INTO users (fio, login, password_hash, role) VALUES (?,?,?,?)")
                    ->execute([$fio, $login, $hash, $role]);
                $success = "Сотрудник добавлен.";
            } else {
                if ($id === (int)$_SESSION['user_id'] && $role !== 'admin') {
                    $errors[] = "Нельзя снять с себя роль admin.";
                } else {
                    if (trim($pass) !== '') {
                        if (mb_strlen($pass) < 4) $errors[] = "Пароль: минимум 4 символа.";
                        else {
                            $hash = password_hash($pass, PASSWORD_DEFAULT);
                            $pdo->prepare("UPDATE users SET fio=?, login=?, password_hash=?, role=? WHERE id=?")
                                ->execute([$fio, $login, $hash, $role, $id]);
                            $success = "Сотрудник обновлён (пароль изменён).";
                        }
                    } else {
                        $pdo->prepare("UPDATE users SET fio=?, login=?, role=? WHERE id=?")
                            ->execute([$fio, $login, $role, $id]);
                        $success = "Сотрудник обновлён.";
                    }
                }
            }
        }
    }
}

// LOAD EDIT
$editId = (int)($_GET['edit'] ?? 0);
$editUser = null;
if ($editId > 0) {
    $st = $pdo->prepare("SELECT id, fio, login, role FROM users WHERE id=?");
    $st->execute([$editId]);
    $editUser = $st->fetch();
    if (!$editUser) { $errors[] = "Сотрудник не найден."; $editId = 0; }
}

// LIST
$users = $pdo->query("SELECT id, fio, login, role, created_at FROM users ORDER BY id DESC")->fetchAll();
?>
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Сотрудники</title>
  <style>
    body{font-family:Arial; background:#f6f7fb; margin:0; padding:20px;}
    .wrap{max-width:1100px; margin:0 auto;}
    .card{background:#fff; border-radius:14px; padding:16px; box-shadow:0 8px 24px rgba(0,0,0,.07); margin-bottom:16px;}
    h1{margin:0 0 12px;}
    .row{display:grid; grid-template-columns: 1fr 1fr; gap:12px;}
    label{display:block; font-size:13px; margin:6px 0 6px; color:#333;}
    input, select{width:100%; padding:10px 12px; border:1px solid #d7dbe7; border-radius:10px; outline:none;}
    .actions{display:flex; gap:10px; flex-wrap:wrap; margin-top:12px;}
    .btn{border:0; padding:10px 12px; border-radius:10px; cursor:pointer; display:inline-block; text-decoration:none;}
    .btn-primary{background:#3b5bff; color:#fff;}
    .btn-ghost{background:#eef1ff; color:#1b2a7a;}
    .btn-danger{background:#ff3b3b; color:#fff;}
    table{width:100%; border-collapse:collapse;}
    th, td{padding:10px; border-bottom:1px solid #eef0f7; text-align:left; font-size:14px;}
    th{color:#444; font-size:13px;}
    .badge{display:inline-block; padding:4px 10px; border-radius:999px; background:#eef1ff; color:#1b2a7a; font-size:12px;}
    .msg-ok{background:#eaffea; color:#145214; padding:10px 12px; border-radius:10px; margin-bottom:10px;}
    .msg-err{background:#ffecec; color:#7a1515; padding:10px 12px; border-radius:10px; margin-bottom:10px;}
    .small{font-size:12px; color:#666;}
    .topbar{display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;}
  </style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="topbar">
      <h1>Сотрудники</h1>
      <div class="small">
        <?=h((string)($_SESSION['fio'] ?? ''))?> (<?=h((string)($_SESSION['role'] ?? ''))?>) |
        <a href="/logout.php">Выйти</a>
      </div>
    </div>

    <?php if ($success): ?><div class="msg-ok"><?=h($success)?></div><?php endif; ?>
    <?php if ($errors): ?>
      <div class="msg-err">
        <b>Ошибки:</b>
        <ul style="margin:8px 0 0 18px;">
          <?php foreach ($errors as $e): ?><li><?=h($e)?></li><?php endforeach; ?>
        </ul>
      </div>
    <?php endif; ?>

    <form method="post" class="card" style="margin:0;">
      <input type="hidden" name="action" value="save">
      <input type="hidden" name="csrf" value="<?=h(csrf_token())?>">
      <input type="hidden" name="id" value="<?= $editUser ? (int)$editUser['id'] : 0 ?>">

      <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap;">
        <h2 style="margin:0; font-size:18px;"><?= $editUser ? "Редактировать сотрудника" : "Добавить сотрудника" ?></h2>
        <?php if ($editUser): ?>
          <a class="btn btn-ghost" href="/employees.php">Сбросить</a>
        <?php endif; ?>
      </div>

      <div class="row">
        <div>
          <label>ФИО</label>
          <input name="fio" value="<?=h($editUser['fio'] ?? '')?>" required>
        </div>
        <div>
          <label>Логин</label>
          <input name="login" value="<?=h($editUser['login'] ?? '')?>" required>
        </div>
        <div>
          <label>Пароль <?= $editUser ? "(пусто — не менять)" : "" ?></label>
          <input type="password" name="password" placeholder="<?= $editUser ? "необязательно" : "минимум 4 символа" ?>">
        </div>
        <div>
          <label>Роль</label>
          <?php $curRole = $editUser['role'] ?? 'employee'; ?>
          <select name="role" required>
            <option value="employee" <?= $curRole==='employee'?'selected':'' ?>>employee</option>
            <option value="admin" <?= $curRole==='admin'?'selected':'' ?>>admin</option>
          </select>
        </div>
      </div>

      <div class="actions">
        <button class="btn btn-primary" type="submit"><?= $editUser ? "Сохранить" : "Добавить сотрудника" ?></button>
        <?php if ($editUser): ?><a class="btn btn-ghost" href="/employees.php">Отмена</a><?php endif; ?>
      </div>
    </form>
  </div>

  <div class="card">
    <h2 style="margin:0 0 12px; font-size:18px;">Список сотрудников</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th><th>ФИО</th><th>Логин</th><th>Роль</th><th>Создан</th><th>Действия</th>
        </tr>
      </thead>
      <tbody>
      <?php foreach ($users as $u): ?>
        <tr>
          <td><?= (int)$u['id'] ?></td>
          <td><?= h($u['fio']) ?></td>
          <td><?= h($u['login']) ?></td>
          <td><span class="badge"><?= h($u['role']) ?></span></td>
          <td class="small"><?= h((string)$u['created_at']) ?></td>
          <td>
            <a class="btn btn-ghost" href="/employees.php?edit=<?= (int)$u['id'] ?>">Редактировать</a>
            <form method="post" style="display:inline" onsubmit="return confirm('Удалить сотрудника?');">
              <input type="hidden" name="action" value="delete">
              <input type="hidden" name="csrf" value="<?=h(csrf_token())?>">
              <input type="hidden" name="id" value="<?= (int)$u['id'] ?>">
              <button class="btn btn-danger" type="submit">Удалить</button>
            </form>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>

    <div class="small" style="margin-top:10px;">Пароль нигде не отображается — только меняется.</div>
  </div>
</div>
</body>
</html>
