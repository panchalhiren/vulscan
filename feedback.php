<?php
require_once 'includes/auth.php';
require_once 'includes/db.php';
requireLogin();
$uid=currentUserId(); $scanId=(int)($_GET['scan_id']??0); $msg='';
if($_SERVER['REQUEST_METHOD']==='POST' && ($_POST['action']??'')==='alerts'){
    requireCsrf();
    $pdo->prepare("UPDATE users SET alert_email=?, alert_passive=? WHERE user_id=?")
        ->execute([isset($_POST['alert_email'])?1:0, isset($_POST['alert_passive'])?1:0, $uid]);
    header('Location: feedback.php?alerts_saved=1'); exit;
}
$me=activeUser();
if($_SERVER['REQUEST_METHOD']==='POST'){
    requireCsrf();
    $fid=(int)($_POST['scan_id']??0); $com=trim((string)($_POST['comments']??''));
    if(mb_strlen($com)>5000) $com=mb_substr($com,0,5000);
    if($fid&&$com){
        $c=$pdo->prepare("SELECT scan_id FROM scan_requests WHERE scan_id=? AND user_id=?");
        $c->execute([$fid,$uid]);
        if($c->fetch()){$pdo->prepare("INSERT INTO feedback (user_id,scan_id,comments) VALUES (?,?,?)")->execute([$uid,$fid,$com]);$msg='success';}
        else $msg='error';
    } else $msg='empty';
}
$scans=$pdo->prepare("SELECT scan_id,website_url FROM scan_requests WHERE user_id=? ORDER BY scan_date DESC");
$scans->execute([$uid]); $scans=$scans->fetchAll();
$alerts=$pdo->prepare("SELECT v.vuln_type,v.severity,v.description,sr.website_url,sr.scan_id,sr.scan_date FROM vulnerabilities v JOIN scan_requests sr ON v.scan_id=sr.scan_id WHERE sr.user_id=? AND v.severity IN ('Critical','High') ORDER BY FIELD(v.severity,'Critical','High'),sr.scan_date DESC LIMIT 20");
$alerts->execute([$uid]); $alerts=$alerts->fetchAll();
$feedbacks=$pdo->prepare("SELECT f.*,sr.website_url FROM feedback f JOIN scan_requests sr ON f.scan_id=sr.scan_id WHERE f.user_id=? ORDER BY f.created_at DESC LIMIT 10");
$feedbacks->execute([$uid]); $feedbacks=$feedbacks->fetchAll();
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Alerts & Feedback — VulnScan</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" integrity="sha384-T3c6CoIi6uLrA9TneNEoa7RxnatzjcDSCmG1MXxSR1GAsXEV/Dwwykc2MPK8M2HN" crossorigin="anonymous">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<link rel="stylesheet" href="assets/css/style.css">
<script src="assets/js/theme.js"></script>
</head>
<body>
<?php include 'includes/navbar.php'; ?>
<div class="container-fluid px-4 py-4" style="position:relative;z-index:1">

  <div class="page-hdr">
    <div class="page-hdr-eyebrow">~/vulnscan $ alerts --show-critical</div>
    <div class="page-hdr-title"><i class="bi bi-bell" style="color:var(--cyan)"></i> Alerts &amp; Feedback</div>
    <div class="page-hdr-sub">Critical/High vulnerability alerts and scan feedback management.</div>
  </div>

  <div class="row g-4">

    <!-- Alerts -->
    <div class="col-12 col-lg-7">
      <div class="d-flex align-items-center gap-2 mb-3">
        <i class="bi bi-exclamation-triangle" style="color:var(--critical)"></i>
        <span style="font-size:.85rem;font-weight:600;color:var(--bright)">Critical &amp; High Alerts</span>
        <?php if(!empty($alerts)): ?>
        <span class="sev-badge badge-critical ms-1"><?= count($alerts) ?></span>
        <?php endif; ?>
      </div>

      <?php if(empty($alerts)): ?>
      <div class="vs-card p-5 text-center">
        <i class="bi bi-shield-check" style="font-size:3rem;color:var(--green)"></i>
        <p style="color:var(--dim);margin-top:1rem;margin-bottom:0">No critical or high severity findings.</p>
      </div>
      <?php else: foreach($alerts as $a): $sev=strtolower($a['severity']); ?>
      <div class="alert-banner <?= $sev ?> ps-4">
        <div class="d-flex justify-content-between align-items-start gap-2 mb-2">
          <span style="font-size:.88rem;font-weight:600;color:var(--bright)"><?= htmlspecialchars($a['vuln_type']) ?></span>
          <span class="sev-badge badge-<?= $sev ?>"><?= $a['severity'] ?></span>
        </div>
        <div style="font-size:.75rem;color:var(--dim);margin-bottom:.6rem;font-family:'JetBrains Mono',monospace">
          <i class="bi bi-globe me-1"></i><?= htmlspecialchars($a['website_url']) ?>
          &nbsp;·&nbsp;<?= date('M d, Y', strtotime($a['scan_date'])) ?>
        </div>
        <p style="font-size:.82rem;color:var(--body);margin-bottom:.75rem"><?= htmlspecialchars(mb_strimwidth($a['description'],0,200,'…')) ?></p>
        <a href="report.php?scan_id=<?= $a['scan_id'] ?>" class="btn-ghost-vs" style="font-size:.78rem;padding:.35rem .9rem">
          <i class="bi bi-arrow-right-circle"></i> View Report
        </a>
      </div>
      <?php endforeach; endif; ?>
    </div>

    <!-- Feedback -->
    <div class="col-12 col-lg-5">
      <div class="vs-card p-4 mb-3">
        <div class="d-flex align-items-center gap-2 mb-2">
          <i class="bi bi-envelope-paper" style="color:var(--cyan)"></i>
          <span style="font-size:.88rem;font-weight:600;color:var(--bright)">Email Alerts</span>
        </div>
        <p style="font-size:.78rem;color:var(--dim)" class="mb-3">Sent to <span class="mono"><?= e($me['email']) ?></span> when a scan finds a <b>new</b> Critical or High issue (one the previous scan of that site didn't have).</p>
        <?php if(isset($_GET['alerts_saved'])): ?><div class="mb-2" style="font-size:.78rem;color:var(--green)"><i class="bi bi-check-circle"></i> Saved.</div><?php endif; ?>
        <form method="POST">
          <?= csrfField() ?>
          <input type="hidden" name="action" value="alerts">
          <label class="d-flex gap-2 align-items-center mb-2" style="font-size:.84rem;cursor:pointer">
            <input type="checkbox" name="alert_email" class="form-check-input m-0" <?= $me['alert_email']?'checked':'' ?>> Full scans
          </label>
          <label class="d-flex gap-2 align-items-center mb-3" style="font-size:.84rem;cursor:pointer">
            <input type="checkbox" name="alert_passive" class="form-check-input m-0" <?= $me['alert_passive']?'checked':'' ?>> Browser extension (passive) scans
          </label>
          <button type="submit" class="btn-ghost-vs"><i class="bi bi-save"></i> Save alert settings</button>
        </form>
      </div>
      <div class="vs-card p-4 mb-3">
        <div class="d-flex align-items-center gap-2 mb-3">
          <i class="bi bi-chat-left-text" style="color:var(--cyan)"></i>
          <span style="font-size:.88rem;font-weight:600;color:var(--bright)">Submit Feedback</span>
        </div>

        <?php if($msg==='success'): ?>
        <div class="mb-3 px-3 py-2 rounded-3" style="background:rgba(0,255,136,.07);border:1px solid rgba(0,255,136,.2);font-size:.82rem;color:var(--green)">
          <i class="bi bi-check-circle me-1"></i> Feedback submitted successfully.
        </div>
        <?php elseif($msg==='error'): ?>
        <div class="mb-3 px-3 py-2 rounded-3" style="background:rgba(255,45,85,.07);border:1px solid rgba(255,45,85,.2);font-size:.82rem;color:var(--danger-text)">
          <i class="bi bi-exclamation-triangle me-1"></i> Invalid scan selected.
        </div>
        <?php elseif($msg==='empty'): ?>
        <div class="mb-3 px-3 py-2 rounded-3" style="background:rgba(255,214,10,.07);border:1px solid rgba(255,214,10,.2);font-size:.82rem;color:var(--medium)">
          <i class="bi bi-exclamation-circle me-1"></i> Please fill in all fields.
        </div>
        <?php endif; ?>

        <form method="POST">
          <?= csrfField() ?>
          <div class="mb-3">
            <label class="vs-label">Select Scan</label>
            <select name="scan_id" class="vs-select w-100" required>
              <option value="">— Choose a scan —</option>
              <?php foreach($scans as $s): ?>
              <option value="<?= $s['scan_id'] ?>" <?= $scanId===$s['scan_id']?'selected':'' ?>>
                #<?= $s['scan_id'] ?> — <?= htmlspecialchars(mb_strimwidth($s['website_url'],0,45,'…')) ?>
              </option>
              <?php endforeach; ?>
            </select>
          </div>
          <div class="mb-4">
            <label class="vs-label">Comments / False Positive Reason</label>
            <textarea name="comments" class="vs-textarea w-100" rows="4" maxlength="5000" required placeholder="Describe the issue or reason for flagging..."></textarea>
          </div>
          <button type="submit" class="btn-primary-vs w-100 justify-content-center">
            <i class="bi bi-send"></i> Submit Feedback
          </button>
        </form>
      </div>

      <?php if(!empty($feedbacks)): ?>
      <div class="vs-card p-3">
        <div style="font-size:.75rem;font-weight:600;color:var(--dim);text-transform:uppercase;letter-spacing:1px;margin-bottom:.75rem">Recent Feedback</div>
        <?php foreach($feedbacks as $fb): ?>
        <div class="vs-card-inner p-3 mb-2">
          <div class="mono mb-1" style="font-size:.72rem;color:var(--cyan)">
            #<?= $fb['scan_id'] ?> — <?= htmlspecialchars(mb_strimwidth($fb['website_url'],0,40,'…')) ?>
          </div>
          <p style="font-size:.82rem;color:var(--body);margin-bottom:.4rem"><?= htmlspecialchars($fb['comments']) ?></p>
          <div style="font-size:.7rem;color:var(--dim)"><?= date('M d, Y · H:i', strtotime($fb['created_at'])) ?></div>
        </div>
        <?php endforeach; ?>
      </div>
      <?php endif; ?>
    </div>

  </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js" integrity="sha384-C6RzsynM9kWDrMNeT87bh95OGNyZPhcTNXj1NW7RuBCsyN/o0jlpcV8Qyq46cDfL" crossorigin="anonymous"></script>
<script src="assets/js/app.js"></script>
</body>
</html>
