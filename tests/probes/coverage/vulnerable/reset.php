<?php
function send_reset($email, $token) {
    $link = "https://" . $_SERVER['HTTP_HOST'] . "/reset.php?token=" . $token;  // expect: SAST-RESET-001
    mail($email, "Password reset", $link);
}

if (strpos($_SERVER['REQUEST_URI'], '/admin') === 0 && empty($_SESSION['admin'])) {  // expect: SAST-AUTHZ-004
    http_response_code(403);
    exit;
}
