<?php
// Must be first — prevent any stray output from breaking JSON
ob_start();

require_once 'includes/auth.php';
require_once 'includes/db.php';
require_once 'includes/scan_service.php';

set_time_limit(120);
header('Content-Type: application/json');

function respond(array $data, int $code = 200): never {
    ob_end_clean();
    http_response_code($code);
    echo json_encode($data);
    exit;
}

require_once 'includes/domains.php';

if (!activeUser())                          respond(['error' => 'Unauthorized'], 401);
if ($_SERVER['REQUEST_METHOD'] !== 'POST')  respond(['error' => 'Invalid request'], 405);
if (!verifyCsrf())                          respond(['error' => 'Invalid or expired form token. Reload the page and try again.'], 400);

$uid = currentUserId();
$admin = isAdmin();
// Release the session lock so the user's other pages keep working while the scan runs
session_write_close();

$url     = UrlGuard::normalize((string)($_POST['target_url'] ?? ''));
$modules = $_POST['modules'] ?? [];
$modules = is_array($modules) ? array_values(array_intersect(ScannerEngine::MODULES, $modules)) : [];
if (!$modules) respond(['error' => 'Select at least one scan module.'], 422);

// Full scans send attack payloads: only on domains the user has proven they control
if ($reason = fullScanBlockedReason($pdo, $uid, $admin, $url)) {
    respond(['error' => $reason, 'needs_verification' => true], 403);
}
if (scanRateLimited($pdo, $uid, 'full')) {
    respond(['error' => 'Scan limit reached (' . FULL_SCAN_LIMIT . ' full scans per ' . RATE_WINDOW_MINUTES . ' minutes). Try again later.'], 429);
}

try {
    $result = runScan($pdo, $uid, $url, $modules, 'full');
    respond(['scan_id' => $result['scan_id'], 'vuln_count' => count($result['findings'])]);
} catch (TargetBlockedException | ScanException $e) {
    respond(['error' => $e->getMessage()], 422);
} catch (Throwable $e) {
    error_log('VulnScan scan failed: ' . $e);
    respond(['error' => 'Scan failed due to an internal error.'], 500);
}
