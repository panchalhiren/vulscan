<?php
require_once 'includes/auth.php';
// Logout is POST-only with a CSRF token, so other sites cannot log users out
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !verifyCsrf()) {
    header('Location: ' . (isLoggedIn() ? 'dashboard.php' : 'login.php'));
    exit;
}
logoutUser();
header('Location: login.php');
exit;
