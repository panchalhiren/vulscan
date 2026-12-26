<?php
require_once 'includes/auth.php';
requireLogin();
$prefillUrl = htmlspecialchars($_GET['url'] ?? '');
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>New Scan — VulnScan</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" integrity="sha384-T3c6CoIi6uLrA9TneNEoa7RxnatzjcDSCmG1MXxSR1GAsXEV/Dwwykc2MPK8M2HN" crossorigin="anonymous">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
<link rel="stylesheet" href="assets/css/style.css">
<script src="assets/js/theme.js"></script>
</head>
<body>
<?php include 'includes/navbar.php'; ?>
<div class="container py-4" style="max-width:800px;position:relative;z-index:1">

  <div class="page-hdr">
    <div class="page-hdr-eyebrow">~/vulnscan $ new-scan --interactive</div>
    <div class="page-hdr-title"><i class="bi bi-terminal" style="color:var(--cyan)"></i> New Vulnerability Scan</div>
    <div class="page-hdr-sub">Configure target and modules, then launch automated security analysis.</div>
  </div>

  <div class="vs-card p-4 mb-3">
    <div id="urlError" class="d-none mb-3 px-3 py-2 rounded-3" style="background:rgba(255,45,85,.07);border:1px solid rgba(255,45,85,.2);font-size:.82rem;color:var(--danger-text);font-family:'JetBrains Mono',monospace"></div>

    <form id="scanForm">
      <?= csrfField() ?>
      <!-- URL -->
      <div class="mb-4">
        <label class="vs-label">target_url <span style="color:var(--critical)">*</span></label>
        <div style="display:flex;align-items:center;background:var(--bg-card2);border:1px solid var(--border);border-radius:10px;overflow:hidden;transition:border-color .2s" id="urlWrap">
          <input type="text" id="targetUrl" name="target_url" maxlength="500"
                 style="flex:1;background:transparent;border:none;outline:none;color:var(--bright);font-family:'JetBrains Mono',monospace;font-size:.88rem;padding:.65rem 1rem"
                 placeholder="example.com  or  http://target.com"
                 value="<?= $prefillUrl ?>" autocomplete="off">
        </div>
        <div style="font-size:.7rem;color:var(--dim);margin-top:.4rem;font-family:'JetBrains Mono',monospace">// https:// is added automatically if you leave it out</div>
      </div>

      <!-- Modules -->
      <div class="mb-4">
        <label class="vs-label">scan_modules <span style="color:var(--dim);font-weight:400;text-transform:none;letter-spacing:0;font-size:.7rem">— select checks to run</span></label>
        <div class="row g-2">
          <?php
          $mods = [
            ['sqli',   'bi-database-exclamation','SQL Injection',       'SQLi',   'Tests query params for injection patterns & DB errors'],
            ['xss',    'bi-code-slash',           'Cross-Site Scripting','XSS',    'Checks for reflected & DOM-based XSS'],
            ['csrf',   'bi-shield-x',             'CSRF Detection',     'CSRF',   'Detects missing anti-CSRF tokens in forms'],
            ['headers','bi-hdd-network',          'Security Headers',   'HEADERS','Validates CSP, HSTS, X-Frame-Options etc.'],
            ['info',   'bi-info-circle',          'Info Disclosure',    'INFO',   'Detects exposed paths, server banners, IPs'],
          ];
          foreach ($mods as [$v,$ic,$lb,$tg,$dc]): ?>
          <div class="col-12 col-sm-6">
            <label class="module-card">
              <input type="checkbox" name="modules[]" value="<?= $v ?>" class="form-check-input mt-0 flex-shrink-0" checked>
              <div class="module-icon"><i class="bi <?= $ic ?>"></i></div>
              <div>
                <div class="d-flex align-items-center gap-2 mb-1">
                  <span class="module-name"><?= $lb ?></span>
                  <span class="module-tag"><?= $tg ?></span>
                </div>
                <div class="module-desc"><?= $dc ?></div>
              </div>
            </label>
          </div>
          <?php endforeach; ?>
        </div>
      </div>

      <!-- Authorization -->
      <div class="d-flex gap-2 align-items-start mb-4 p-3 rounded-3" style="font-size:.8rem;color:var(--body);background:var(--bg-card2);border:1px solid var(--border)">
        <i class="bi bi-patch-check" style="color:var(--cyan)"></i>
        <span>Full scans send attack payloads, so they only run on domains you have verified.
          <a href="domains.php" style="font-weight:600">Manage verified domains →</a></span>
      </div>

      <button type="submit" id="submitBtn" class="btn-primary-vs px-4">
        <i class="bi bi-play-circle"></i> Launch Scan
      </button>
    </form>
  </div>

  <!-- Terminal Progress -->
  <div id="progressWrap" class="d-none">
    <div class="vs-terminal">
      <div class="vs-terminal-bar">
        <div class="t-dot red"></div>
        <div class="t-dot yellow"></div>
        <div class="t-dot green"></div>
        <div class="vs-terminal-title">vulnscan-engine — scanning</div>
      </div>
      <div class="vs-terminal-body">
        <div class="t-dim">VulnScan Engine v1.0 — Automated Security Analysis</div>
        <div class="t-dim mb-3">Target: <span class="t-cyan" id="termTarget"></span></div>

        <div class="mb-3">
          <div class="d-flex justify-content-between align-items-center mb-2">
            <span class="scan-status-text" id="scanStatus">Initializing</span>
            <div class="d-flex gap-3" style="font-family:'JetBrains Mono',monospace;font-size:.7rem;color:var(--dim)">
              <span>elapsed: <span id="scanElapsed">0s</span></span>
              <span id="scanPct">0%</span>
            </div>
          </div>
          <div class="vs-progress-wrap">
            <div class="vs-progress-bar" id="scanProgressBar" style="width:0%"></div>
          </div>
        </div>

        <div class="row g-0">
          <?php
          $steps=[['step1','Fetching target page'],['step2','Checking security headers'],['step3','Testing SQL Injection'],['step4','Testing XSS reflection'],['step5','Checking CSRF tokens'],['step6','Scanning info disclosure'],['step7','Generating report']];
          foreach($steps as [$id,$lbl]): ?>
          <div class="col-12 col-sm-6">
            <div class="scan-step" id="<?= $id ?>">
              <span class="step-ic"></span><span><?= $lbl ?></span>
            </div>
          </div>
          <?php endforeach; ?>
        </div>
      </div>
    </div>
  </div>

</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js" integrity="sha384-C6RzsynM9kWDrMNeT87bh95OGNyZPhcTNXj1NW7RuBCsyN/o0jlpcV8Qyq46cDfL" crossorigin="anonymous"></script>
<script src="assets/js/app.js"></script>
</body>
</html>
