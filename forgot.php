<?php
require_once 'includes/auth.php';
require_once 'includes/db.php';
require_once 'includes/mailer.php';
require_once 'includes/auth_layout.php';
if (isLoggedIn()) { header('Location: dashboard.php'); exit; }

$sent = false; $error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $email = strtolower(trim((string)($_POST['email'] ?? '')));
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Enter a valid email address.';
    } else {
        $st = $pdo->prepare("SELECT user_id, name, is_blocked FROM users WHERE email = ?");
        $st->execute([$email]);
        $u = $st->fetch();

        if ($u && !$u['is_blocked']) {
            // At most 3 reset emails per account per hour
            $c = $pdo->prepare("SELECT COUNT(*) FROM password_resets WHERE user_id = ? AND created_at > (NOW() - INTERVAL 1 HOUR)");
            $c->execute([$u['user_id']]);
            if ((int)$c->fetchColumn() < 3) {
                $token = bin2hex(random_bytes(32));          // emailed; only its hash is stored
                $pdo->prepare("INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, NOW() + INTERVAL ? MINUTE)")
                    ->execute([$u['user_id'], hash('sha256', $token), RESET_TOKEN_MINUTES]);
                $link = APP_URL . 'reset.php?token=' . $token;
                sendMail($email, 'Reset your VulnScan password', mailLayout('Reset your password',
                    '<p>Hi ' . e($u['name']) . ',</p>'
                    . '<p>Someone (hopefully you) asked to reset the password for your VulnScan account.</p>'
                    . '<p style="margin:22px 0"><a href="' . e($link) . '" style="background:#2563eb;color:#fff;padding:11px 22px;border-radius:8px;text-decoration:none;font-weight:600">Choose a new password</a></p>'
                    . '<p style="font-size:13px;color:#64748b">This link works once and expires in ' . RESET_TOKEN_MINUTES . ' minutes. If you did not ask for this, ignore this email — your password stays the same.</p>'));
            }
        }
        // Same answer whether or not the account exists, so emails can't be probed
        $sent = true;
    }
}

authPageStart('Forgot password', 'PASSWORD RECOVERY', 'RESET PASSWORD');
if ($sent) {
    authMessage('ok', 'If an account exists for that email, a reset link is on its way. Check your inbox (and spam folder).');
    if (SMTP_HOST === '') {
        echo '<p style="font-size:.75rem;color:var(--dim)">Email is not configured yet, so the message was written to <span class="mono">storage/mail.log</span> on the server.</p>';
    }
} else {
    if ($error) authMessage('error', $error); ?>
    <p style="font-size:.84rem;color:var(--body)" class="mb-3">Enter your account email and we'll send you a link to choose a new password.</p>
    <form method="POST">
      <?= csrfField() ?>
      <div class="mb-4">
        <label class="vs-label">Email Address</label>
        <input type="email" name="email" class="vs-input vs-input-mono w-100" placeholder="user@domain.com" required autocomplete="email">
      </div>
      <button type="submit" class="btn-primary-vs w-100 justify-content-center"><i class="bi bi-envelope"></i> Send reset link</button>
    </form>
<?php }
authPageEnd();
