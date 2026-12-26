<?php
require_once 'includes/auth.php';
require_once 'includes/db.php';
requireAdmin();
$me = currentUserId();
$tab = in_array($_GET['tab'] ?? '', ['users', 'scans', 'feedback'], true) ? $_GET['tab'] : 'users';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $target = (int)($_POST['user_id'] ?? 0);
    $action = $_POST['action'] ?? '';
    if ($target && $target !== $me) {            // admins can't block or demote themselves
        $sql = [
            'block'   => "UPDATE users SET is_blocked = 1 WHERE user_id = ?",
            'unblock' => "UPDATE users SET is_blocked = 0 WHERE user_id = ?",
            'promote' => "UPDATE users SET role = 'admin' WHERE user_id = ?",
            'demote'  => "UPDATE users SET role = 'user' WHERE user_id = ?",
        ][$action] ?? null;
        if ($sql) $pdo->prepare($sql)->execute([$target]);
        if ($action === 'block') $pdo->prepare("DELETE FROM api_tokens WHERE user_id = ?")->execute([$target]);
    }
    header('Location: admin.php?tab=users'); exit;
}

$stats = $pdo->query("SELECT
    (SELECT COUNT(*) FROM users) users,
    (SELECT COUNT(*) FROM users WHERE is_blocked = 1) blocked,
    (SELECT COUNT(*) FROM scan_requests) scans,
    (SELECT COUNT(*) FROM scan_requests WHERE scan_date > NOW() - INTERVAL 1 DAY) scans_today,
    (SELECT COUNT(*) FROM vulnerabilities WHERE severity IN ('Critical','High')) serious,
    (SELECT COUNT(*) FROM feedback) feedback")->fetch();

$q = trim((string)($_GET['q'] ?? ''));
if ($tab === 'users') {
    $st = $pdo->prepare("SELECT u.user_id, u.name, u.email, u.role, u.is_blocked, u.created_at,
            COUNT(s.scan_id) scans, MAX(s.scan_date) last_scan,
            SUM(s.scan_date > NOW() - INTERVAL 1 HOUR) scans_hour
        FROM users u LEFT JOIN scan_requests s ON s.user_id = u.user_id
        WHERE (? = '' OR u.name LIKE ? OR u.email LIKE ?)
        GROUP BY u.user_id ORDER BY u.created_at DESC LIMIT 200");
    $st->execute([$q, "%$q%", "%$q%"]);
    $rows = $st->fetchAll();
} elseif ($tab === 'scans') {
    $st = $pdo->prepare("SELECT s.scan_id, s.website_url, s.scan_date, s.status, s.scan_mode, u.name, u.email,
            COUNT(v.vulnerability_id) vc
        FROM scan_requests s JOIN users u ON u.user_id = s.user_id
        LEFT JOIN vulnerabilities v ON v.scan_id = s.scan_id
        WHERE (? = '' OR s.website_url LIKE ? OR u.email LIKE ?)
        GROUP BY s.scan_id ORDER BY s.scan_date DESC LIMIT 200");
    $st->execute([$q, "%$q%", "%$q%"]);
    $rows = $st->fetchAll();
} else {
    $rows = $pdo->query("SELECT f.*, u.name, u.email, s.website_url FROM feedback f
        JOIN users u ON u.user_id = f.user_id JOIN scan_requests s ON s.scan_id = f.scan_id
        ORDER BY f.created_at DESC LIMIT 200")->fetchAll();
}

function adminAction(int $uid, string $action, string $label, string $icon): string {
    return '<form method="POST" class="d-inline m-0">' . csrfField()
        . '<input type="hidden" name="user_id" value="' . $uid . '"><input type="hidden" name="action" value="' . $action . '">'
        . '<button type="submit" class="btn-ghost-vs" style="padding:.28rem .6rem;font-size:.74rem"><i class="bi ' . $icon . '"></i> ' . $label . '</button></form>';
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin — VulnScan</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" integrity="sha384-T3c6CoIi6uLrA9TneNEoa7RxnatzjcDSCmG1MXxSR1GAsXEV/Dwwykc2MPK8M2HN" crossorigin="anonymous">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<link rel="stylesheet" href="assets/css/style.css">
<script src="assets/js/theme.js"></script>
</head>
<body>
<?php include 'includes/navbar.php'; ?>
<div class="container-fluid px-4 py-4" style="position:relative;z-index:1">
  <div class="page-hdr">
    <div class="page-hdr-eyebrow">~/vulnscan $ sudo admin</div>
    <div class="page-hdr-title"><i class="bi bi-shield-lock" style="color:var(--cyan)"></i> Admin Panel</div>
    <div class="page-hdr-sub">Users, all scans and feedback across the system.</div>
  </div>

  <div class="row g-3 mb-4">
    <?php foreach ([
      ['Users', $stats['users'], $stats['blocked'] . ' blocked', ''],
      ['Scans', $stats['scans'], $stats['scans_today'] . ' in last 24h', ''],
      ['Critical / High findings', $stats['serious'], 'all users', 'c-critical'],
      ['Feedback', $stats['feedback'], 'flags & comments', 'c-orange'],
    ] as [$label, $num, $sub, $cls]): ?>
    <div class="col-6 col-xl-3">
      <div class="stat-card <?= $cls ?>">
        <div class="stat-label"><?= $label ?></div>
        <div class="stat-num"><?= (int)$num ?></div>
        <div class="stat-trend"><?= e($sub) ?></div>
      </div>
    </div>
    <?php endforeach; ?>
  </div>

  <div class="d-flex flex-wrap gap-2 align-items-center mb-3">
    <?php foreach (['users' => 'Users', 'scans' => 'All scans', 'feedback' => 'Feedback'] as $k => $lbl): ?>
      <a href="admin.php?tab=<?= $k ?>" class="filter-tab<?= $tab === $k ? ' active' : '' ?>" style="text-decoration:none"><?= $lbl ?></a>
    <?php endforeach; ?>
    <?php if ($tab !== 'feedback'): ?>
    <form method="GET" class="ms-auto d-flex gap-2">
      <input type="hidden" name="tab" value="<?= $tab ?>">
      <input type="text" name="q" value="<?= e($q) ?>" class="vs-input" style="padding:.4rem .8rem !important;min-width:220px" placeholder="Search <?= $tab === 'users' ? 'name or email' : 'URL or email' ?>">
      <button class="btn-ghost-vs"><i class="bi bi-search"></i></button>
    </form>
    <?php endif; ?>
  </div>

  <div class="vs-card overflow-hidden"><div class="table-responsive">
  <table class="vs-table">
  <?php if ($tab === 'users'): ?>
    <thead><tr><th>User</th><th>Role</th><th>Joined</th><th>Scans</th><th>Last hour</th><th>Status</th><th>Actions</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $u): $uid = (int)$u['user_id']; ?>
      <tr>
        <td><div style="font-weight:600;color:var(--bright)"><?= e($u['name']) ?><?= $uid === $me ? ' <span style="color:var(--dim);font-weight:400">(you)</span>' : '' ?></div><div class="mono" style="font-size:.75rem;color:var(--dim)"><?= e($u['email']) ?></div></td>
        <td><?= $u['role'] === 'admin' ? '<span class="sev-badge badge-high">Admin</span>' : '<span style="color:var(--dim);font-size:.8rem">User</span>' ?></td>
        <td style="font-size:.78rem;color:var(--dim);white-space:nowrap"><?= date('M d, Y', strtotime($u['created_at'])) ?></td>
        <td class="mono"><?= (int)$u['scans'] ?></td>
        <td class="mono" style="<?= (int)$u['scans_hour'] > 30 ? 'color:var(--critical);font-weight:700' : '' ?>"><?= (int)$u['scans_hour'] ?></td>
        <td><?= $u['is_blocked'] ? '<span class="sev-badge badge-critical">Blocked</span>' : '<span class="sev-badge badge-low">Active</span>' ?></td>
        <td style="white-space:nowrap">
          <?php if ($uid !== $me):
            echo $u['is_blocked'] ? adminAction($uid, 'unblock', 'Unblock', 'bi-unlock') : adminAction($uid, 'block', 'Block', 'bi-slash-circle');
            echo ' ' . ($u['role'] === 'admin' ? adminAction($uid, 'demote', 'Remove admin', 'bi-person-dash') : adminAction($uid, 'promote', 'Make admin', 'bi-person-up'));
          endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  <?php elseif ($tab === 'scans'): ?>
    <thead><tr><th>#</th><th>Target</th><th>User</th><th>Date</th><th>Type</th><th>Status</th><th>Findings</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($rows as $s): ?>
      <tr>
        <td class="mono" style="color:var(--dim);font-size:.75rem">#<?= (int)$s['scan_id'] ?></td>
        <td class="mono" style="font-size:.78rem;max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"><?= e($s['website_url']) ?></td>
        <td style="font-size:.8rem"><?= e($s['email']) ?></td>
        <td style="font-size:.78rem;color:var(--dim);white-space:nowrap"><?= date('M d, H:i', strtotime($s['scan_date'])) ?></td>
        <td style="font-size:.78rem"><?= $s['scan_mode'] === 'passive' ? 'Passive' : 'Full' ?></td>
        <td style="font-size:.78rem"><?= e($s['status']) ?></td>
        <td class="mono"><?= (int)$s['vc'] ?></td>
        <td><a href="report.php?scan_id=<?= (int)$s['scan_id'] ?>" class="btn-ghost-vs" style="padding:.28rem .6rem;font-size:.74rem"><i class="bi bi-file-earmark-text"></i></a></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  <?php else: ?>
    <thead><tr><th>Date</th><th>User</th><th>Scan</th><th>Comment</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $f): ?>
      <tr>
        <td style="font-size:.78rem;color:var(--dim);white-space:nowrap"><?= date('M d, Y H:i', strtotime($f['created_at'])) ?></td>
        <td style="font-size:.8rem"><?= e($f['email']) ?></td>
        <td><a href="report.php?scan_id=<?= (int)$f['scan_id'] ?>" class="mono" style="font-size:.78rem">#<?= (int)$f['scan_id'] ?></a> <span class="mono" style="font-size:.72rem;color:var(--dim)"><?= e(mb_strimwidth($f['website_url'], 0, 40, '…')) ?></span></td>
        <td style="font-size:.82rem;max-width:480px"><?= nl2br(e($f['comments'])) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  <?php endif; ?>
  <?php if (!$rows): ?><tbody><tr><td colspan="8" class="text-center py-5" style="color:var(--dim)">Nothing here yet.</td></tr></tbody><?php endif; ?>
  </table>
  </div></div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js" integrity="sha384-C6RzsynM9kWDrMNeT87bh95OGNyZPhcTNXj1NW7RuBCsyN/o0jlpcV8Qyq46cDfL" crossorigin="anonymous"></script>
</body>
</html>
