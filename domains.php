<?php
require_once 'includes/auth.php';
require_once 'includes/db.php';
require_once 'includes/domains.php';
requireLogin();
$uid = currentUserId();
$flash = null;   // [type, text]

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = $_POST['action'] ?? '';

    if ($action === 'add') {
        $domain = normalizeDomain((string)($_POST['domain'] ?? ''));
        if (!$domain) {
            $flash = ['error', 'Enter a valid domain name, e.g. example.com'];
        } else {
            $pdo->prepare("INSERT IGNORE INTO verified_domains (user_id, domain, token) VALUES (?, ?, ?)")
                ->execute([$uid, $domain, bin2hex(random_bytes(16))]);
            $flash = ['ok', "Added {$domain}. Follow one of the two methods below, then click Verify."];
        }
    } elseif ($action === 'verify' || $action === 'delete') {
        $st = $pdo->prepare("SELECT * FROM verified_domains WHERE domain_id = ? AND user_id = ?");
        $st->execute([(int)($_POST['domain_id'] ?? 0), $uid]);
        $row = $st->fetch();
        if ($row && $action === 'delete') {
            $pdo->prepare("DELETE FROM verified_domains WHERE domain_id = ?")->execute([$row['domain_id']]);
            $flash = ['ok', "Removed {$row['domain']}."];
        } elseif ($row) {
            session_write_close();           // network checks can take a few seconds
            [$ok, $info] = checkDomainOwnership($row['domain'], $row['token']);
            if ($ok) {
                $pdo->prepare("UPDATE verified_domains SET verified_at = NOW(), verify_method = ? WHERE domain_id = ?")
                    ->execute([$info, $row['domain_id']]);
                $flash = ['ok', "{$row['domain']} is verified (" . ($info === 'dns' ? 'DNS record' : 'file') . "). You can now run full scans on it and its subdomains."];
            } else {
                $flash = ['error', $info];
            }
        }
    }
}

$st = $pdo->prepare("SELECT * FROM verified_domains WHERE user_id = ? ORDER BY verified_at IS NULL DESC, created_at DESC");
$st->execute([$uid]);
$domains = $st->fetchAll();
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Domains — VulnScan</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" integrity="sha384-T3c6CoIi6uLrA9TneNEoa7RxnatzjcDSCmG1MXxSR1GAsXEV/Dwwykc2MPK8M2HN" crossorigin="anonymous">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<link rel="stylesheet" href="assets/css/style.css">
<script src="assets/js/theme.js"></script>
</head>
<body>
<?php include 'includes/navbar.php'; ?>
<div class="container py-4" style="max-width:900px;position:relative;z-index:1">

  <div class="page-hdr">
    <div class="page-hdr-eyebrow">~/vulnscan $ domains --verify</div>
    <div class="page-hdr-title"><i class="bi bi-patch-check" style="color:var(--cyan)"></i> Verified Domains</div>
    <div class="page-hdr-sub">Full scans send attack payloads, so they only run on websites you prove you control. Verifying a domain also covers its subdomains.</div>
  </div>

  <?php if ($flash): [$ft, $fm] = $flash; ?>
  <div class="mb-4 px-3 py-2 rounded-3" style="font-size:.85rem;<?= $ft === 'ok'
      ? 'background:rgba(0,255,136,.07);border:1px solid rgba(0,255,136,.25);color:var(--green)'
      : 'background:rgba(255,45,85,.07);border:1px solid rgba(255,45,85,.25);color:var(--danger-text)' ?>">
    <i class="bi <?= $ft === 'ok' ? 'bi-check-circle' : 'bi-exclamation-triangle' ?> me-1"></i> <?= e($fm) ?>
  </div>
  <?php endif; ?>

  <div class="vs-card p-4 mb-4">
    <form method="POST" class="d-flex gap-2 flex-wrap align-items-end">
      <?= csrfField() ?>
      <input type="hidden" name="action" value="add">
      <div style="flex:1;min-width:240px">
        <label class="vs-label">Add a domain</label>
        <input type="text" name="domain" maxlength="253" required class="vs-input vs-input-mono w-100" placeholder="example.com">
      </div>
      <button type="submit" class="btn-primary-vs"><i class="bi bi-plus-circle"></i> Add domain</button>
    </form>
  </div>

  <?php if (!$domains): ?>
  <div class="vs-card p-5 text-center">
    <i class="bi bi-globe2" style="font-size:2.6rem;color:var(--dim)"></i>
    <p class="mt-3 mb-0" style="color:var(--dim)">No domains yet. Add one above to start.</p>
  </div>
  <?php endif; ?>

  <?php foreach ($domains as $d): $verified = $d['verified_at'] !== null; ?>
  <div class="vs-card p-4 mb-3">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
      <div class="d-flex align-items-center gap-2">
        <span class="mono" style="font-size:1rem;font-weight:600;color:var(--bright)"><?= e($d['domain']) ?></span>
        <span class="sev-badge <?= $verified ? 'badge-low' : 'badge-medium' ?>"><?= $verified ? 'Verified' : 'Pending' ?></span>
      </div>
      <div class="d-flex gap-2">
        <?php if (!$verified): ?>
        <form method="POST" class="m-0">
          <?= csrfField() ?><input type="hidden" name="action" value="verify"><input type="hidden" name="domain_id" value="<?= (int)$d['domain_id'] ?>">
          <button type="submit" class="btn-primary-vs" style="padding:.45rem 1.1rem"><i class="bi bi-shield-check"></i> Verify</button>
        </form>
        <?php else: ?>
        <a href="scan.php?url=<?= urlencode('https://' . $d['domain'] . '/') ?>" class="btn-ghost-vs"><i class="bi bi-play-circle"></i> Full scan</a>
        <?php endif; ?>
        <form method="POST" class="m-0">
          <?= csrfField() ?><input type="hidden" name="action" value="delete"><input type="hidden" name="domain_id" value="<?= (int)$d['domain_id'] ?>">
          <button type="submit" class="btn-ghost-vs" title="Remove"><i class="bi bi-trash"></i></button>
        </form>
      </div>
    </div>

    <?php if ($verified): ?>
      <div style="font-size:.8rem;color:var(--dim)">Verified <?= date('M d, Y', strtotime($d['verified_at'])) ?> by <?= $d['verify_method'] === 'dns' ? 'DNS record' : 'file' ?>. Keep the record or file in place.</div>
    <?php else: ?>
      <div class="row g-3 mt-1">
        <div class="col-12 col-md-6">
          <div class="vs-card-inner p-3 h-100">
            <div style="font-size:.8rem;font-weight:600;color:var(--bright)" class="mb-2">Option A — DNS TXT record</div>
            <div style="font-size:.78rem;color:var(--body)" class="mb-2">At your domain provider, add a <b>TXT</b> record on <span class="mono"><?= e($d['domain']) ?></span> (host <span class="mono">@</span>) with this value:</div>
            <input type="text" readonly class="vs-input vs-input-mono w-100" style="font-size:.75rem !important" value="vulnscan-verify=<?= e($d['token']) ?>">
          </div>
        </div>
        <div class="col-12 col-md-6">
          <div class="vs-card-inner p-3 h-100">
            <div style="font-size:.8rem;font-weight:600;color:var(--bright)" class="mb-2">Option B — upload a file</div>
            <div style="font-size:.78rem;color:var(--body)" class="mb-2">Create this file so it opens at <span class="mono">https://<?= e($d['domain']) . VERIFY_FILE_PATH ?></span>, containing:</div>
            <input type="text" readonly class="vs-input vs-input-mono w-100" style="font-size:.75rem !important" value="<?= e($d['token']) ?>">
          </div>
        </div>
      </div>
    <?php endif; ?>
  </div>
  <?php endforeach; ?>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js" integrity="sha384-C6RzsynM9kWDrMNeT87bh95OGNyZPhcTNXj1NW7RuBCsyN/o0jlpcV8Qyq46cDfL" crossorigin="anonymous"></script>
</body>
</html>
