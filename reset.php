<?php
require_once 'includes/auth.php';
require_once 'includes/db.php';
require_once 'includes/auth_layout.php';

$token = (string)($_GET['token'] ?? $_POST['token'] ?? '');
$reset = false;
if (preg_match('/^[a-f0-9]{64}$/', $token)) {
    $st = $pdo->prepare("SELECT reset_id, user_id FROM password_resets
                         WHERE token_hash = ? AND used_at IS NULL AND expires_at > NOW()");
    $st->execute([hash('sha256', $token)]);
    $reset = $st->fetch();
}

$error = '';
if ($reset && $_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $pass = (string)($_POST['password'] ?? ''); $conf = (string)($_POST['confirm'] ?? '');
    if (strlen($pass) < 8)       $error = 'Password must be at least 8 characters.';
    elseif (strlen($pass) > 72)  $error = 'Password must be 72 characters or fewer.';
    elseif ($pass !== $conf)     $error = 'Passwords do not match.';
    else {
        $pdo->beginTransaction();
        $pdo->prepare("UPDATE users SET password_hash = ? WHERE user_id = ?")
            ->execute([password_hash($pass, PASSWORD_BCRYPT), $reset['user_id']]);
        // This link is spent, and any other outstanding links for the account die with it
        $pdo->prepare("UPDATE password_resets SET used_at = NOW() WHERE user_id = ? AND used_at IS NULL")
            ->execute([$reset['user_id']]);
        $pdo->prepare("DELETE FROM login_attempts WHERE email = (SELECT email FROM users WHERE user_id = ?)")
            ->execute([$reset['user_id']]);
        $pdo->commit();
        header('Location: login.php?reset=1'); exit;
    }
}

authPageStart('Choose a new password', 'PASSWORD RECOVERY', 'NEW PASSWORD');
if (!$reset) {
    authMessage('error', 'This reset link is invalid, already used, or expired.');
    echo '<a href="forgot.php" class="btn-primary-vs w-100 justify-content-center"><i class="bi bi-arrow-repeat"></i> Request a new link</a>';
} else {
    if ($error) authMessage('error', $error); ?>
    <form method="POST">
      <?= csrfField() ?>
      <input type="hidden" name="token" value="<?= e($token) ?>">
      <div class="mb-3">
        <label class="vs-label">New password <span style="font-weight:400;text-transform:none;letter-spacing:0">(min 8 chars)</span></label>
        <input type="password" name="password" class="vs-input vs-input-mono w-100" required minlength="8" maxlength="72" autocomplete="new-password">
      </div>
      <div class="mb-4">
        <label class="vs-label">Confirm new password</label>
        <input type="password" name="confirm" class="vs-input vs-input-mono w-100" required minlength="8" maxlength="72" autocomplete="new-password">
      </div>
      <button type="submit" class="btn-primary-vs w-100 justify-content-center"><i class="bi bi-shield-lock"></i> Save new password</button>
    </form>
<?php }
authPageEnd();
