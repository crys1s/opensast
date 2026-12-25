<?php
function folder($email) { return __DIR__ . '/data/' . strtolower($email); }

function show() {
    $email = $_REQUEST['email'];
    $id = $_REQUEST['id'];
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return 'invalid address';
    } else if (!is_numeric($id)) {
        return 'invalid id';
    }
    $file = folder($email) . '/' . $id . '.json';
    header('Content-Length: ' . filesize($file));
    readfile($file);
}
