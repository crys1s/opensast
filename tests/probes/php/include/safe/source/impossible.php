<?php
// an allow-list, and the request stops when the check fails
$file = $_GET['page'];
$allowed = ['include.php', 'file1.php', 'file2.php'];
if (!in_array($file, $allowed)) {
    echo "ERROR: File not found!";
    exit;
}
$html = "<pre>Hello " . htmlspecialchars($_GET['name']) . "</pre>";
