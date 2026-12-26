<?php
require_once 'includes/auth.php';
require_once 'includes/db.php';
requireLogin();
$uid = currentUserId();
$newToken = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = $_POST['action'] ?? '';
    if ($action === 'create') {
        $newToken = 'vs_' . bin2hex(random_bytes(24));      // shown once, only the hash is stored
        $label = trim((string)($_POST['label'] ?? '')) ?: 'Browser extension';
        $pdo->prepare("INSERT INTO api_tokens (user_id, token_hash, label) VALUES (?, ?, ?)")
            ->execute([$uid, hash('sha256', $newToken), mb_substr($label, 0, 100)]);
    } elseif ($action === 'revoke') {
        $pdo->prepare("DELETE FROM api_tokens WHERE token_id = ? AND user_id = ?")
            ->execute([(int)($_POST['token_id'] ?? 0), $uid]);
        header('Location: extension.php'); exit;
    }
}

$st = $pdo->prepare("SELECT token_id, label, created_at, last_used_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC");
$st->execute([$uid]);
$tokens = $st->fetchAll();

$scheme  = isHttps() ? 'https' : 'http';
$baseUrl = $scheme . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . rtrim(dirname($_SERVER['SCRIPT_NAME']), '/\\') . '/';
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Browser Extension — VulnScan</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" integrity="sha384-T3c6CoIi6uLrA9TneNEoa7RxnatzjcDSCmG1MXxSR1GAsXEV/Dwwykc2MPK8M2HN" crossorigin="anonymous">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<link rel="stylesheet" href="assets/css/style.css">
<script src="assets/js/theme.js"></script>
</head>
<body>
<?php include 'includes/navbar.php'; ?>
<div class="container py-4" style="max-width:860px;position:relative;z-index:1">

  <div class="page-hdr">
    <div class="page-hdr-eyebrow">~/vulnscan $ extension --setup</div>
    <div class="page-hdr-title"><i class="bi bi-puzzle" style="color:var(--cyan)"></i> Chrome Extension</div>
    <div class="page-hdr-sub">Check every website you visit automatically, without copying URLs.</div>
  </div>

  <?php if ($newToken): ?>
  <div class="vs-card p-4 mb-4" style="border-color:rgba(0,255,136,.3)">
    <div style="font-size:.85rem;color:var(--green);font-weight:600" class="mb-2"><i class="bi bi-key me-1"></i> New API token — copy it now, it will not be shown again</div>
    <input type="text" readonly class="vs-input vs-input-mono w-100" value="<?= e($newToken) ?>">
  </div>
  <?php endif; ?>

  <div class="vs-card p-4 mb-4">
    <div style="font-size:.9rem;font-weight:600;color:var(--bright)" class="mb-3">How it works</div>
    <ul style="font-size:.82rem;color:var(--body)" class="mb-0">
      <li>When a page finishes loading, the extension asks this server for a <b>passive</b> check of that site: one normal page load, then analysis of headers, forms and page source. No attack payloads are sent to sites you visit.</li>
      <li>The icon badge shows the risk (red = Critical/High, yellow = Medium, green = Low/none). Click it for a short summary and a <b>View full report</b> button.</li>
      <li>Only the site's origin (e.g. <span class="mono">https://example.com/</span>) is sent — never the full path or query string. Results are reused for <?= PASSIVE_CACHE_HOURS ?> hours.</li>
      <li>For a full active scan (SQLi, XSS, sensitive files) use <a href="scan.php" style="color:var(--cyan)">New Scan</a> on sites you are authorized to test.</li>
    </ul>
  </div>

  <div class="vs-card p-4 mb-4">
    <div style="font-size:.9rem;font-weight:600;color:var(--bright)" class="mb-3">Install</div>
    <ol style="font-size:.82rem;color:var(--body)" class="mb-0">
      <li>Open <span class="mono">chrome://extensions</span> and turn on <b>Developer mode</b>.</li>
      <li>Click <b>Load unpacked</b> and pick the <span class="mono">chrome-extension</span> folder inside the VulnScan project.</li>
      <li>Create a token below, then open the extension's <b>Options</b> and enter:<br>
        Server URL: <span class="mono" style="color:var(--cyan)"><?= e($baseUrl) ?></span><br>API token: the token you created.</li>
    </ol>
  </div>

  <div class="vs-card p-4">
    <div style="font-size:.9rem;font-weight:600;color:var(--bright)" class="mb-3">API tokens</div>
    <form method="POST" class="d-flex gap-2 flex-wrap mb-3">
      <?= csrfField() ?>
      <input type="hidden" name="action" value="create">
      <input type="text" name="label" maxlength="100" class="vs-input" placeholder="Label (e.g. Work laptop)" style="flex:1;min-width:200px">
      <button type="submit" class="btn-primary-vs"><i class="bi bi-plus-circle"></i> Create token</button>
    </form>
    <?php if (!$tokens): ?>
      <p style="font-size:.8rem;color:var(--dim)" class="mb-0">No tokens yet.</p>
    <?php else: ?>
    <table class="vs-table">
      <thead><tr><th>Label</th><th>Created</th><th>Last used</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($tokens as $t): ?>
        <tr>
          <td><?= e($t['label']) ?></td>
          <td style="font-size:.78rem;color:var(--dim)"><?= date('M d, Y', strtotime($t['created_at'])) ?></td>
          <td style="font-size:.78rem;color:var(--dim)"><?= $t['last_used_at'] ? date('M d, Y · H:i', strtotime($t['last_used_at'])) : 'never' ?></td>
          <td>
            <form method="POST" class="m-0">
              <?= csrfField() ?>
              <input type="hidden" name="action" value="revoke">
              <input type="hidden" name="token_id" value="<?= (int)$t['token_id'] ?>">
              <button type="submit" class="btn-ghost-vs" style="font-size:.75rem;padding:.3rem .7rem"><i class="bi bi-trash"></i> Revoke</button>
            </form>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    <?php endif; ?>
  </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js" integrity="sha384-C6RzsynM9kWDrMNeT87bh95OGNyZPhcTNXj1NW7RuBCsyN/o0jlpcV8Qyq46cDfL" crossorigin="anonymous"></script>
</body>
</html>
