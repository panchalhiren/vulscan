<?php
require_once 'includes/auth.php';
require_once 'includes/db.php';
requireLogin();
$scanId=(int)($_GET['scan_id']??0);
if(!$scanId){header('Location: history.php');exit;}
// Owners see their own scans; admins can open any scan
$scan=$pdo->prepare("SELECT * FROM scan_requests WHERE scan_id=? AND (user_id=? OR ?=1)");
$scan->execute([$scanId,currentUserId(),isAdmin()?1:0]); $scan=$scan->fetch();
if(!$scan){header('Location: history.php');exit;}
$report=$pdo->prepare("SELECT * FROM reports WHERE scan_id=?");
$report->execute([$scanId]); $report=$report->fetch();
$vulns=$pdo->prepare("SELECT * FROM vulnerabilities WHERE scan_id=? ORDER BY FIELD(severity,'Critical','High','Medium','Low')");
$vulns->execute([$scanId]); $vulns=$vulns->fetchAll();
$counts=['Critical'=>0,'High'=>0,'Medium'=>0,'Low'=>0];
foreach($vulns as $v) $counts[$v['severity']]++;
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Report #<?= $scanId ?> — VulnScan</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" integrity="sha384-T3c6CoIi6uLrA9TneNEoa7RxnatzjcDSCmG1MXxSR1GAsXEV/Dwwykc2MPK8M2HN" crossorigin="anonymous">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<link rel="stylesheet" href="assets/css/style.css">
<script src="assets/js/theme.js"></script>
</head>
<body>
<?php include 'includes/navbar.php'; ?>
<div class="container-fluid px-4 py-4" style="position:relative;z-index:1">

  <div class="page-hdr d-flex flex-wrap justify-content-between align-items-start gap-3">
    <div>
      <div class="page-hdr-eyebrow">~/vulnscan $ report --id=<?= $scanId ?></div>
      <div class="page-hdr-title"><i class="bi bi-file-earmark-bar-graph" style="color:var(--cyan)"></i> Scan Report #<?= $scanId ?></div>
      <div class="page-hdr-sub d-flex flex-wrap gap-3 mt-1">
        <span><i class="bi bi-globe me-1" style="color:var(--cyan)"></i><span class="mono" style="font-size:.8rem"><?= htmlspecialchars($scan['website_url']) ?></span></span>
        <span><i class="bi bi-calendar3 me-1"></i><?= date('M d, Y · H:i', strtotime($scan['scan_date'])) ?></span>
        <span><i class="bi bi-sliders me-1"></i><?= $scan['scan_mode']==='passive' ? 'Passive scan (browser extension)' : 'Full scan' ?></span>
      </div>
    </div>
    <div class="d-flex gap-2 no-print flex-wrap">
      <?php if($scan['scan_mode']==='passive'): ?>
      <a href="scan.php?url=<?= urlencode($scan['website_url']) ?>" class="btn-ghost-vs"><i class="bi bi-play-circle"></i> Run Full Scan</a>
      <?php endif; ?>
      <a href="feedback.php?scan_id=<?= $scanId ?>" class="btn-ghost-vs"><i class="bi bi-flag"></i> Flag</a>
      <button type="button" data-action="print" class="btn-ghost-vs"><i class="bi bi-printer"></i> Export</button>
    </div>
  </div>

  <?php if($report): ?>
  <div class="vs-card-inner px-4 py-3 mb-4" style="border-left:3px solid var(--cyan)">
    <span style="font-size:.78rem;color:var(--dim);font-family:'JetBrains Mono',monospace">
      <i class="bi bi-info-circle me-1" style="color:var(--cyan)"></i><?= htmlspecialchars($report['summary']) ?>
    </span>
  </div>
  <?php endif; ?>

  <!-- Severity counts -->
  <div class="row g-3 mb-4">
    <?php
    $sevCfg=[
      'Critical'=>['var(--critical)','rgba(255,45,85,.1)','rgba(255,45,85,.2)'],
      'High'    =>['var(--high)',    'rgba(255,107,0,.1)', 'rgba(255,107,0,.2)'],
      'Medium'  =>['var(--medium)', 'rgba(255,214,10,.08)','rgba(255,214,10,.2)'],
      'Low'     =>['var(--green)',  'rgba(0,255,136,.06)', 'rgba(0,255,136,.15)'],
    ];
    foreach($sevCfg as $sev=>[$col,$bg,$bdr]): ?>
    <div class="col-6 col-lg-3">
      <div class="stat-card text-center" style="border-color:<?= $bdr ?>">
        <div style="font-family:'Orbitron',monospace;font-size:2.4rem;font-weight:700;color:<?= $col ?>;text-shadow:0 0 20px <?= $col ?>44;line-height:1"><?= $counts[$sev] ?></div>
        <div class="stat-label mt-2"><?= $sev ?></div>
      </div>
    </div>
    <?php endforeach; ?>
  </div>

  <!-- Filter tabs -->
  <div class="d-flex gap-2 flex-wrap mb-4 no-print">
    <button class="filter-tab active" data-filter="all">All (<?= count($vulns) ?>)</button>
    <?php foreach($counts as $sev=>$cnt): if($cnt>0): ?>
    <button class="filter-tab" data-filter="<?= strtolower($sev) ?>"><?= $sev ?> (<?= $cnt ?>)</button>
    <?php endif; endforeach; ?>
  </div>

  <!-- Findings -->
  <?php if($scan['status']==='Failed'): ?>
  <div class="vs-card p-5 text-center">
    <i class="bi bi-x-octagon" style="font-size:3.5rem;color:var(--critical)"></i>
    <h5 class="mt-3" style="color:var(--danger-text)">Scan Failed</h5>
    <p style="color:var(--dim);font-size:.85rem">The target could not be scanned, so these results say nothing about its security.</p>
  </div>
  <?php elseif(empty($vulns)): ?>
  <div class="vs-card p-5 text-center">
    <i class="bi bi-shield-check" style="font-size:3.5rem;color:var(--green)"></i>
    <h5 class="mt-3" style="color:var(--green)">No Issues Detected</h5>
    <p style="color:var(--dim);font-size:.85rem">The selected checks found nothing. This is not proof the site is secure — automated checks cover only a few common problems.</p>
  </div>
  <?php else: foreach($vulns as $v): $sev=strtolower($v['severity']); ?>
  <div class="vuln-card <?= $sev ?>" data-severity="<?= $sev ?>">
    <div class="d-flex flex-wrap justify-content-between align-items-start gap-2 mb-3">
      <div class="vuln-title"><?= htmlspecialchars($v['vuln_type']) ?></div>
      <span class="sev-badge badge-<?= $sev ?>"><?= $v['severity'] ?></span>
    </div>
    <div class="row g-3">
      <div class="col-12 col-md-6">
        <div class="vuln-section-label"><i class="bi bi-exclamation-circle me-1"></i>Description</div>
        <div class="vuln-text"><?= nl2br(htmlspecialchars($v['description'])) ?></div>
      </div>
      <div class="col-12 col-md-6">
        <div class="vuln-section-label" style="color:var(--cyan)"><i class="bi bi-wrench me-1"></i>Remediation</div>
        <div class="vuln-text"><?= nl2br(htmlspecialchars($v['remediation'])) ?></div>
      </div>
    </div>
  </div>
  <?php endforeach; endif; ?>

</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js" integrity="sha384-C6RzsynM9kWDrMNeT87bh95OGNyZPhcTNXj1NW7RuBCsyN/o0jlpcV8Qyq46cDfL" crossorigin="anonymous"></script>
<script src="assets/js/app.js"></script>
</body>
</html>
