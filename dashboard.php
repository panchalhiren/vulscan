<?php
require_once 'includes/auth.php';
require_once 'includes/db.php';
requireLogin();
$uid = currentUserId();

$totalScans = $pdo->prepare("SELECT COUNT(*) FROM scan_requests WHERE user_id=?");
$totalScans->execute([$uid]); $totalScans = $totalScans->fetchColumn();

$safeCount = $pdo->prepare("SELECT COUNT(DISTINCT sr.scan_id) FROM scan_requests sr LEFT JOIN vulnerabilities v ON sr.scan_id=v.scan_id WHERE sr.user_id=? AND v.vulnerability_id IS NULL AND sr.status='Completed'");
$safeCount->execute([$uid]); $safeCount = $safeCount->fetchColumn();

$vulnCount = $pdo->prepare("SELECT COUNT(DISTINCT sr.scan_id) FROM scan_requests sr JOIN vulnerabilities v ON sr.scan_id=v.scan_id WHERE sr.user_id=?");
$vulnCount->execute([$uid]); $vulnCount = $vulnCount->fetchColumn();

$critCount = $pdo->prepare("SELECT COUNT(*) FROM vulnerabilities v JOIN scan_requests sr ON v.scan_id=sr.scan_id WHERE sr.user_id=? AND v.severity='Critical'");
$critCount->execute([$uid]); $critCount = $critCount->fetchColumn();

$recent = $pdo->prepare("SELECT sr.scan_id,sr.website_url,sr.scan_date,sr.status,COUNT(v.vulnerability_id) as vc,MAX(CASE v.severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END) as ms FROM scan_requests sr LEFT JOIN vulnerabilities v ON sr.scan_id=v.scan_id WHERE sr.user_id=? GROUP BY sr.scan_id ORDER BY sr.scan_date DESC LIMIT 6");
$recent->execute([$uid]); $recentScans = $recent->fetchAll();

// ── Chart data ──
$sevRows = $pdo->prepare("SELECT v.severity, COUNT(*) c FROM vulnerabilities v JOIN scan_requests sr ON sr.scan_id=v.scan_id WHERE sr.user_id=? GROUP BY v.severity");
$sevRows->execute([$uid]);
$sevCounts = array_merge(['Critical'=>0,'High'=>0,'Medium'=>0,'Low'=>0], array_column($sevRows->fetchAll(), 'c', 'severity'));

$wk = $pdo->prepare("SELECT YEARWEEK(scan_date,1) yw, COUNT(*) c FROM scan_requests WHERE user_id=? AND scan_date >= (CURDATE() - INTERVAL 8 WEEK) GROUP BY yw");
$wk->execute([$uid]);
$wkMap = array_column($wk->fetchAll(), 'c', 'yw');
$weeks = [];
for ($i = 7; $i >= 0; $i--) {
    $monday = strtotime("monday this week -{$i} week");
    $weeks[] = ['label' => date('M j', $monday), 'count' => (int)($wkMap[date('oW', $monday)] ?? 0)];
}

$sevMap = [0=>['Safe','safe'],1=>['Low','low'],2=>['Medium','medium'],3=>['High','high'],4=>['Critical','critical']];
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dashboard — VulnScan</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" integrity="sha384-T3c6CoIi6uLrA9TneNEoa7RxnatzjcDSCmG1MXxSR1GAsXEV/Dwwykc2MPK8M2HN" crossorigin="anonymous">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<link rel="stylesheet" href="assets/css/style.css">
<script src="assets/js/theme.js"></script>
</head>
<body>
<?php include 'includes/navbar.php'; ?>
<div class="container-fluid px-4 py-4" style="position:relative;z-index:1">

  <!-- Header -->
  <div class="page-hdr">
    <div class="page-hdr-eyebrow">~/vulnscan $ dashboard --overview</div>
    <div class="page-hdr-title">
      Security Dashboard
      <span class="live-dot" style="width:8px;height:8px"></span>
    </div>
    <div class="page-hdr-sub">Welcome back, <span class="text-cyan mono"><?= e(currentUserName()) ?></span> — here's your security posture.</div>
  </div>

  <!-- Stat Cards -->
  <div class="row g-3 mb-4">
    <div class="col-6 col-xl-3">
      <div class="stat-card">
        <div class="d-flex justify-content-between align-items-start mb-3">
          <div class="stat-label">Total Scans</div>
          <div class="stat-icon" style="background:rgba(13,110,253,.12);border:1px solid rgba(13,110,253,.2)">
            <i class="bi bi-search" style="color:var(--blue)"></i>
          </div>
        </div>
        <div class="stat-num"><?= $totalScans ?></div>
        <div class="stat-trend">All time scans</div>
      </div>
    </div>
    <div class="col-6 col-xl-3">
      <div class="stat-card c-green">
        <div class="d-flex justify-content-between align-items-start mb-3">
          <div class="stat-label">Safe Sites</div>
          <div class="stat-icon" style="background:rgba(0,255,136,.08);border:1px solid rgba(0,255,136,.15)">
            <i class="bi bi-shield-check" style="color:var(--green)"></i>
          </div>
        </div>
        <div class="stat-num" style="text-shadow:0 0 20px rgba(0,255,136,.3)"><?= $safeCount ?></div>
        <div class="stat-trend">No vulnerabilities found</div>
      </div>
    </div>
    <div class="col-6 col-xl-3">
      <div class="stat-card c-orange">
        <div class="d-flex justify-content-between align-items-start mb-3">
          <div class="stat-label">Vulnerable</div>
          <div class="stat-icon" style="background:rgba(255,107,0,.1);border:1px solid rgba(255,107,0,.2)">
            <i class="bi bi-exclamation-triangle" style="color:var(--high)"></i>
          </div>
        </div>
        <div class="stat-num" style="text-shadow:0 0 20px rgba(255,107,0,.3)"><?= $vulnCount ?></div>
        <div class="stat-trend">Issues detected</div>
      </div>
    </div>
    <div class="col-6 col-xl-3">
      <div class="stat-card c-critical">
        <div class="d-flex justify-content-between align-items-start mb-3">
          <div class="stat-label">Critical Alerts</div>
          <div class="stat-icon" style="background:rgba(255,45,85,.1);border:1px solid rgba(255,45,85,.2)">
            <i class="bi bi-bug" style="color:var(--critical)"></i>
          </div>
        </div>
        <div class="stat-num" style="text-shadow:0 0 20px rgba(255,45,85,.3)"><?= $critCount ?></div>
        <div class="stat-trend">Needs immediate action</div>
      </div>
    </div>
  </div>

  <!-- Charts -->
  <div class="row g-3 mb-4">
    <div class="col-12 col-lg-5">
      <div class="vs-card p-4 h-100">
        <div style="font-size:.9rem;font-weight:600;color:var(--bright)">Findings by severity</div>
        <div style="font-size:.75rem;color:var(--dim)" class="mb-3">All your scans · <?= array_sum($sevCounts) ?> findings</div>
        <?php $maxSev = max(1, max($sevCounts)); ?>
        <svg viewBox="0 0 400 176" width="100%" role="img" aria-label="Findings by severity">
          <?php $y = 6; foreach (['Critical'=>'--critical','High'=>'--high','Medium'=>'--medium','Low'=>'--low'] as $sev => $var):
            $n = (int)$sevCounts[$sev]; $w = $n ? max(8, round($n / $maxSev * 250)) : 0; ?>
            <g>
              <title><?= $sev ?>: <?= $n ?> finding(s)</title>
              <rect x="0" y="<?= $y - 4 ?>" width="400" height="40" fill="transparent"/>
              <text x="0" y="<?= $y + 20 ?>" style="fill:var(--body);font-size:13px;font-weight:500"><?= $sev ?></text>
              <rect x="78" y="<?= $y + 6 ?>" width="250" height="20" rx="4" style="fill:var(--bg-card3)"/>
              <?php if ($w): ?><rect x="78" y="<?= $y + 6 ?>" width="<?= $w ?>" height="20" rx="4" style="fill:var(<?= $var ?>)"/><?php endif; ?>
              <text x="<?= 78 + max($w, 0) + 8 ?>" y="<?= $y + 21 ?>" style="fill:var(--bright);font-size:13px;font-weight:700;font-family:'JetBrains Mono',monospace"><?= $n ?></text>
            </g>
          <?php $y += 42; endforeach; ?>
        </svg>
      </div>
    </div>
    <div class="col-12 col-lg-7">
      <div class="vs-card p-4 h-100">
        <div style="font-size:.9rem;font-weight:600;color:var(--bright)">Scans per week</div>
        <div style="font-size:.75rem;color:var(--dim)" class="mb-3">Last 8 weeks · <?= array_sum(array_column($weeks, 'count')) ?> scans</div>
        <?php $maxWk = max(1, max(array_column($weeks, 'count'))); $plotH = 130; $bw = 52; $gap = 14; ?>
        <svg viewBox="0 0 <?= 8 * ($bw + $gap) ?> <?= $plotH + 44 ?>" width="100%" role="img" aria-label="Scans per week">
          <line x1="0" y1="<?= $plotH + 18 ?>" x2="<?= 8 * ($bw + $gap) ?>" y2="<?= $plotH + 18 ?>" style="stroke:var(--border2);stroke-width:1"/>
          <?php foreach ($weeks as $i => $wkk):
            $h = $wkk['count'] ? max(4, round($wkk['count'] / $maxWk * $plotH)) : 0;
            $x = $i * ($bw + $gap) + $gap / 2; $top = $plotH + 18 - $h; ?>
            <g>
              <title>Week of <?= $wkk['label'] ?>: <?= $wkk['count'] ?> scan(s)</title>
              <rect x="<?= $x - $gap / 2 ?>" y="0" width="<?= $bw + $gap ?>" height="<?= $plotH + 44 ?>" fill="transparent"/>
              <?php if ($h): ?>
                <path d="M<?= $x ?>,<?= $plotH + 18 ?> V<?= $top + 4 ?> Q<?= $x ?>,<?= $top ?> <?= $x + 4 ?>,<?= $top ?> H<?= $x + $bw - 4 ?> Q<?= $x + $bw ?>,<?= $top ?> <?= $x + $bw ?>,<?= $top + 4 ?> V<?= $plotH + 18 ?> Z" style="fill:var(--blue)"/>
                <text x="<?= $x + $bw / 2 ?>" y="<?= $top - 5 ?>" text-anchor="middle" style="fill:var(--bright);font-size:12px;font-weight:700;font-family:'JetBrains Mono',monospace"><?= $wkk['count'] ?></text>
              <?php endif; ?>
              <text x="<?= $x + $bw / 2 ?>" y="<?= $plotH + 36 ?>" text-anchor="middle" style="fill:var(--dim);font-size:11px"><?= $wkk['label'] ?></text>
            </g>
          <?php endforeach; ?>
        </svg>
      </div>
    </div>
  </div>

  <!-- Quick Scan -->
  <div class="quick-scan-bar mb-4">
    <div class="d-flex align-items-center gap-2 mb-3">
      <i class="bi bi-lightning-charge" style="color:var(--cyan)"></i>
      <span class="mono" style="font-size:.75rem;color:var(--dim);letter-spacing:1px">// QUICK SCAN</span>
    </div>
    <form action="scan.php" method="GET" class="d-flex gap-2 flex-wrap align-items-center">
      <div class="flex-grow-1" style="max-width:520px;position:relative">
        <span style="position:absolute;left:1rem;top:50%;transform:translateY(-50%);color:var(--dim);font-family:'JetBrains Mono',monospace;font-size:.8rem;pointer-events:none">$</span>
        <input type="url" name="url" class="vs-input vs-input-mono w-100" placeholder="https://target.com" style="padding-left:2rem">
      </div>
      <button type="submit" class="btn-primary-vs">
        <i class="bi bi-play-circle"></i> Launch Scan
      </button>
      <a href="scan.php" class="btn-ghost-vs">
        <i class="bi bi-sliders"></i> Advanced
      </a>
    </form>
  </div>

  <!-- Recent Scans -->
  <div class="vs-card">
    <div class="d-flex justify-content-between align-items-center px-4 py-3" style="border-bottom:1px solid var(--border)">
      <div>
        <span style="font-size:.9rem;font-weight:600;color:var(--bright)">Recent Scans</span>
        <span class="mono ms-2" style="font-size:.68rem;color:var(--dim)"><?= count($recentScans) ?> records</span>
      </div>
      <a href="history.php" class="btn-ghost-vs" style="font-size:.78rem;padding:.35rem .9rem">
        View All <i class="bi bi-arrow-right"></i>
      </a>
    </div>
    <div class="table-responsive">
      <table class="vs-table">
        <thead><tr>
          <th>Target URL</th><th>Scanned</th><th>Status</th><th>Findings</th><th>Risk</th><th>Action</th>
        </tr></thead>
        <tbody>
        <?php if (empty($recentScans)): ?>
          <tr><td colspan="6" class="text-center py-5" style="color:var(--dim)">
            No scans yet. <a href="scan.php" style="color:var(--cyan)">Start your first scan →</a>
          </td></tr>
        <?php else: foreach ($recentScans as $s):
          [$sl,$sc] = $sevMap[$s['ms'] ?? 0];
        ?>
          <tr>
            <td style="max-width:260px">
              <div style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--cyan);font-family:'JetBrains Mono',monospace;font-size:.8rem">
                <?= htmlspecialchars($s['website_url']) ?>
              </div>
            </td>
            <td style="color:var(--dim);font-size:.78rem;white-space:nowrap"><?= date('M d, Y · H:i', strtotime($s['scan_date'])) ?></td>
            <td>
              <span class="sev-badge" style="<?= $s['status']==='Completed'?'background:rgba(0,255,136,.08);color:var(--green);border:1px solid rgba(0,255,136,.2)':($s['status']==='Failed'?'background:rgba(255,45,85,.08);color:var(--danger-text);border:1px solid rgba(255,45,85,.2)':'background:rgba(255,214,10,.08);color:var(--medium);border:1px solid rgba(255,214,10,.2)') ?>">
                <?= $s['status'] ?>
              </span>
            </td>
            <td><span class="mono" style="font-size:.85rem;color:var(--bright)"><?= $s['vc'] ?></span></td>
            <td><span class="sev-badge badge-<?= $sc ?>"><?= $sl ?></span></td>
            <td>
              <a href="report.php?scan_id=<?= $s['scan_id'] ?>" class="btn-ghost-vs" style="font-size:.75rem;padding:.3rem .75rem">
                <i class="bi bi-file-earmark-text"></i> Report
              </a>
            </td>
          </tr>
        <?php endforeach; endif; ?>
        </tbody>
      </table>
    </div>
  </div>

</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js" integrity="sha384-C6RzsynM9kWDrMNeT87bh95OGNyZPhcTNXj1NW7RuBCsyN/o0jlpcV8Qyq46cDfL" crossorigin="anonymous"></script>
<script src="assets/js/app.js"></script>
</body>
</html>
