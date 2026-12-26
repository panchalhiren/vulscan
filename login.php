<?php
require_once 'includes/auth.php';
require_once 'includes/db.php';
if (isLoggedIn()) { header('Location: dashboard.php'); exit; }
$error = ''; $registered = isset($_GET['registered']);
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $email = strtolower(trim((string)($_POST['email'] ?? ''))); $password = (string)($_POST['password'] ?? '');
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';

    // Brute-force protection: too many recent failures for this IP + email locks it for a while
    $pdo->prepare("DELETE FROM login_attempts WHERE attempted_at < (NOW() - INTERVAL 1 DAY)")->execute();
    $st = $pdo->prepare("SELECT COUNT(*) FROM login_attempts WHERE ip=? AND email=? AND attempted_at > (NOW() - INTERVAL ? MINUTE)");
    $st->execute([$ip, $email, LOGIN_LOCKOUT_MINUTES]);
    if ((int)$st->fetchColumn() >= LOGIN_MAX_FAILURES) {
        $error = 'Too many failed attempts. Try again in ' . LOGIN_LOCKOUT_MINUTES . ' minutes.';
    } else {
        $u = false;
        if ($email !== '' && $password !== '') {
            $st = $pdo->prepare("SELECT user_id,name,password_hash,is_blocked FROM users WHERE email=?");
            $st->execute([$email]); $u = $st->fetch();
        }
        $ok = $u && password_verify($password, $u['password_hash']);
        if ($ok && $u['is_blocked']) {
            $error = 'This account has been suspended. Contact the administrator.';
        } elseif ($ok) {
            $pdo->prepare("DELETE FROM login_attempts WHERE ip=? AND email=?")->execute([$ip, $email]);
            loginUser((int)$u['user_id'], $u['name']);
            header('Location: dashboard.php'); exit;
        } else {
            $pdo->prepare("INSERT INTO login_attempts (ip, email) VALUES (?, ?)")->execute([$ip, mb_substr($email, 0, 150)]);
            $error = 'Invalid email or password.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Login — VulnScan</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" integrity="sha384-T3c6CoIi6uLrA9TneNEoa7RxnatzjcDSCmG1MXxSR1GAsXEV/Dwwykc2MPK8M2HN" crossorigin="anonymous">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<link rel="stylesheet" href="assets/css/style.css">
<script src="assets/js/theme.js"></script>
</head>
<body>
<div class="bg-layer"><div class="bg-grid"></div><div class="bg-glow1"></div><div class="bg-glow2"></div><div class="bg-scanline"></div></div>
<button type="button" class="theme-toggle theme-toggle-float" data-theme-toggle title="Switch light / dark theme"><i class="bi bi-moon-stars"></i><i class="bi bi-sun-fill"></i></button>
<div class="auth-page">
  <div style="width:100%;max-width:460px;position:relative;z-index:1">

    <div class="auth-box">
      <div class="auth-box-top">
        <div class="nav-shield d-inline-block mb-3">
          <svg width="64" height="64" viewBox="0 0 32 32" fill="none">
            <path d="M16 2L4 7v9c0 7 5.4 13.5 12 15 6.6-1.5 12-8 12-15V7L16 2z" fill="#0d6efd" opacity=".9"/>
            <path d="M16 2L4 7v9c0 7 5.4 13.5 12 15 6.6-1.5 12-8 12-15V7L16 2z" fill="none" stroke="rgba(0,212,255,.5)" stroke-width=".6"/>
            <circle cx="16" cy="16" r="5" stroke="rgba(255,255,255,.85)" stroke-width="1.2" fill="none"/>
            <circle cx="16" cy="16" r="9" stroke="#00d4ff" stroke-width=".8" fill="none" stroke-dasharray="2.5 2"/>
            <circle cx="16" cy="16" r="2" fill="#00d4ff"/>
            <line x1="16" y1="7" x2="16" y2="11" stroke="rgba(0,212,255,.6)" stroke-width=".8"/>
            <line x1="16" y1="21" x2="16" y2="25" stroke="rgba(0,212,255,.6)" stroke-width=".8"/>
            <line x1="7"  y1="16" x2="11" y2="16" stroke="rgba(0,212,255,.6)" stroke-width=".8"/>
            <line x1="21" y1="16" x2="25" y2="16" stroke="rgba(0,212,255,.6)" stroke-width=".8"/>
          </svg>
        </div>
        <div class="auth-logo-name">VulnScan</div>
        <p style="font-size:.72rem;color:var(--dim);font-family:'JetBrains Mono',monospace;letter-spacing:2px;margin-top:.4rem">
          VULNERABILITY SCANNING SYSTEM
        </p>
      </div>

      <div class="auth-box-body">
        <div class="auth-section-label">// AUTHENTICATE</div>

        <?php if (isset($_GET['reset'])): ?>
        <div class="mb-3 px-3 py-2 rounded-3" style="background:rgba(0,255,136,.07);border:1px solid rgba(0,255,136,.2);font-size:.82rem;color:var(--green)">
          <i class="bi bi-check-circle me-1"></i> Password changed. Sign in with your new password.
        </div>
        <?php endif; ?>
        <?php if ($registered): ?>
        <div class="mb-3 px-3 py-2 rounded-3" style="background:rgba(0,255,136,.07);border:1px solid rgba(0,255,136,.2);font-size:.82rem;color:var(--green)">
          <i class="bi bi-check-circle me-1"></i> Account created. Sign in below.
        </div>
        <?php endif; ?>
        <?php if ($error): ?>
        <div class="mb-3 px-3 py-2 rounded-3" style="background:rgba(255,45,85,.07);border:1px solid rgba(255,45,85,.2);font-size:.82rem;color:var(--danger-text)">
          <i class="bi bi-exclamation-triangle me-1"></i> <?= htmlspecialchars($error) ?>
        </div>
        <?php endif; ?>

        <form method="POST">
          <?= csrfField() ?>
          <div class="mb-3">
            <label class="vs-label">Email Address</label>
            <input type="email" name="email" class="vs-input vs-input-mono w-100" placeholder="user@domain.com" required autocomplete="email">
          </div>
          <div class="mb-4">
            <div class="d-flex justify-content-between align-items-baseline">
              <label class="vs-label">Password</label>
              <a href="forgot.php" style="font-size:.75rem;text-decoration:none">Forgot password?</a>
            </div>
            <input type="password" name="password" class="vs-input vs-input-mono w-100" placeholder="••••••••" required>
          </div>
          <button type="submit" class="btn-primary-vs w-100 justify-content-center">
            <i class="bi bi-terminal"></i> Access System
          </button>
        </form>

        <div class="divider"></div>
        <p class="text-center mb-0" style="font-size:.78rem;color:var(--dim)">
          No account? <a href="register.php" style="color:var(--cyan);text-decoration:none;font-weight:500">Request access</a>
        </p>
      </div>
    </div>

    <p class="text-center mt-3" style="font-size:.65rem;color:var(--dim);font-family:'JetBrains Mono',monospace;letter-spacing:1px">
      AUTHORIZED USE ONLY &nbsp;·&nbsp; VULNSCAN v1.0
    </p>
  </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js" integrity="sha384-C6RzsynM9kWDrMNeT87bh95OGNyZPhcTNXj1NW7RuBCsyN/o0jlpcV8Qyq46cDfL" crossorigin="anonymous"></script>
</body>
</html>
