<?php
require_once 'includes/auth.php';
require_once 'includes/db.php';
requireLogin();
$uid=currentUserId();
$sevRank=['Low'=>1,'Medium'=>2,'High'=>3,'Critical'=>4];
$fSev=(string)($_GET['severity']??''); if(!isset($sevRank[$fSev])) $fSev='';
$fDate=(string)($_GET['date']??''); if(!preg_match('/^\d{4}-\d{2}-\d{2}$/',$fDate)) $fDate='';
$fMode=(string)($_GET['mode']??''); if(!in_array($fMode,['full','passive'],true)) $fMode='';
$sql="SELECT sr.scan_id,sr.website_url,sr.scan_date,sr.status,sr.scan_mode,COUNT(v.vulnerability_id) as vc,MAX(CASE v.severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END) as ms FROM scan_requests sr LEFT JOIN vulnerabilities v ON sr.scan_id=v.scan_id WHERE sr.user_id=:uid";
$params=[':uid'=>$uid];
if($fDate){$sql.=" AND DATE(sr.scan_date)=:date";$params[':date']=$fDate;}
if($fMode){$sql.=" AND sr.scan_mode=:mode";$params[':mode']=$fMode;}
$sql.=" GROUP BY sr.scan_id";
// Filter on the numeric rank: MAX() on an ENUM column compares the text, not the severity order
if($fSev){$sql.=" HAVING ms=:sev";$params[':sev']=$sevRank[$fSev];}
$sql.=" ORDER BY sr.scan_date DESC";
$stmt=$pdo->prepare($sql); $stmt->execute($params); $scans=$stmt->fetchAll();
$sevMap=[0=>'Safe',1=>'Low',2=>'Medium',3=>'High',4=>'Critical'];
$sevCls=['Safe'=>'safe','Low'=>'low','Medium'=>'medium','High'=>'high','Critical'=>'critical'];
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Scan History — VulnScan</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" integrity="sha384-T3c6CoIi6uLrA9TneNEoa7RxnatzjcDSCmG1MXxSR1GAsXEV/Dwwykc2MPK8M2HN" crossorigin="anonymous">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<link rel="stylesheet" href="assets/css/style.css">
<script src="assets/js/theme.js"></script>
</head>
<body>
<?php include 'includes/navbar.php'; ?>
<div class="container-fluid px-4 py-4" style="position:relative;z-index:1">

  <div class="page-hdr d-flex flex-wrap justify-content-between align-items-center gap-3">
    <div>
      <div class="page-hdr-eyebrow">~/vulnscan $ history --list</div>
      <div class="page-hdr-title"><i class="bi bi-clock-history" style="color:var(--cyan)"></i> Scan History</div>
      <div class="page-hdr-sub"><?= count($scans) ?> scan(s) found</div>
    </div>
    <a href="scan.php" class="btn-primary-vs no-print"><i class="bi bi-plus-circle"></i> New Scan</a>
  </div>

  <!-- Filters -->
  <div class="vs-card p-3 mb-4">
    <form method="GET" class="d-flex flex-wrap gap-2 align-items-end">
      <div style="flex:1;min-width:200px">
        <label class="vs-label">Search</label>
        <input type="text" id="historySearch" class="vs-input w-100" placeholder="Search URL, status..." style="padding:.5rem .9rem">
      </div>
      <div>
        <label class="vs-label">Severity</label>
        <select name="severity" class="vs-select">
          <option value="">All Severities</option>
          <?php foreach(['Low','Medium','High','Critical'] as $s): ?>
          <option value="<?= $s ?>" <?= $fSev===$s?'selected':'' ?>><?= $s ?></option>
          <?php endforeach; ?>
        </select>
      </div>
      <div>
        <label class="vs-label">Type</label>
        <select name="mode" class="vs-select">
          <option value="">All Types</option>
          <option value="full" <?= $fMode==='full'?'selected':'' ?>>Full scans</option>
          <option value="passive" <?= $fMode==='passive'?'selected':'' ?>>Extension (passive)</option>
        </select>
      </div>
      <div>
        <label class="vs-label">Date</label>
        <input type="date" name="date" class="vs-input" value="<?= htmlspecialchars($fDate) ?>" style="padding:.5rem .9rem">
      </div>
      <div class="d-flex gap-2">
        <button type="submit" class="btn-primary-vs" style="padding:.55rem 1.2rem"><i class="bi bi-funnel"></i> Filter</button>
        <a href="history.php" class="btn-ghost-vs">Reset</a>
      </div>
    </form>
  </div>

  <div class="vs-card overflow-hidden">
    <div class="table-responsive">
      <table class="vs-table" id="historyTable">
        <thead><tr>
          <th>#</th><th>Target URL</th><th>Date</th><th>Status</th><th>Findings</th><th>Risk</th><th>Actions</th>
        </tr></thead>
        <tbody>
        <?php if(empty($scans)): ?>
          <tr><td colspan="7" class="text-center py-5" style="color:var(--dim)">No scans found.</td></tr>
        <?php else: foreach($scans as $s):
          $lbl=$sevMap[$s['ms']??0]; $cls=$sevCls[$lbl];
        ?>
          <tr>
            <td class="mono" style="color:var(--dim);font-size:.75rem">#<?= $s['scan_id'] ?></td>
            <td style="max-width:280px">
              <a href="<?= preg_match('#^https?://#i',$s['website_url']) ? htmlspecialchars($s['website_url']) : '#' ?>" target="_blank" rel="noopener noreferrer"
                 style="color:var(--cyan);text-decoration:none;font-family:'JetBrains Mono',monospace;font-size:.78rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:block">
                <?= htmlspecialchars($s['website_url']) ?>
              </a>
              <?php if($s['scan_mode']==='passive'): ?><span class="mono" style="font-size:.65rem;color:var(--dim)">passive · extension</span><?php endif; ?>
            </td>
            <td style="color:var(--dim);font-size:.78rem;white-space:nowrap"><?= date('M d, Y · H:i', strtotime($s['scan_date'])) ?></td>
            <td>
              <span class="sev-badge" style="<?= $s['status']==='Completed'?'background:rgba(0,255,136,.08);color:var(--green);border:1px solid rgba(0,255,136,.2)':($s['status']==='Failed'?'background:rgba(255,45,85,.08);color:var(--danger-text);border:1px solid rgba(255,45,85,.2)':'background:rgba(255,214,10,.08);color:var(--medium);border:1px solid rgba(255,214,10,.2)') ?>">
                <?= $s['status'] ?>
              </span>
            </td>
            <td class="mono" style="color:var(--bright)"><?= $s['vc'] ?></td>
            <td><span class="sev-badge badge-<?= $cls ?>"><?= $lbl ?></span></td>
            <td>
              <div class="d-flex gap-1">
                <a href="report.php?scan_id=<?= $s['scan_id'] ?>" class="btn-ghost-vs" style="padding:.3rem .65rem;font-size:.75rem">
                  <i class="bi bi-file-earmark-text"></i>
                </a>
                <a href="feedback.php?scan_id=<?= $s['scan_id'] ?>" class="btn-ghost-vs" style="padding:.3rem .65rem;font-size:.75rem">
                  <i class="bi bi-flag"></i>
                </a>
              </div>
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
