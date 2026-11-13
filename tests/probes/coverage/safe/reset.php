<?php
const APP_URL = 'https://shop.example.com';

function send_reset($email, $token) {
    $link = APP_URL . "/reset.php?token=" . $token;
    mail($email, "Password reset", $link);
}

$path = parse_url(rawurldecode($_SERVER['REQUEST_URI']), PHP_URL_PATH);
if (str_starts_with(realpath_like($path), '/admin') && empty($_SESSION['admin'])) {
    http_response_code(403);
    exit;
}
