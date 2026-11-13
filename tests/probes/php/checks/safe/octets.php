<?php
// E0: per-element checks after explode(), as in DVWA's exec/source/impossible.php.

// all four octets are checked under one if, and the address is rebuilt from them
$target = $_REQUEST['ip'];
$target = stripslashes($target);
$octet = explode(".", $target);
if (is_numeric($octet[0]) && is_numeric($octet[1]) && is_numeric($octet[2]) && is_numeric($octet[3]) && sizeof($octet) == 4) {
    $target = $octet[0] . '.' . $octet[1] . '.' . $octet[2] . '.' . $octet[3];
    shell_exec('ping -c 4 ' . $target);
}

// the checked element is used where the check holds
$parts = explode(".", $_GET['ip']);
if (ctype_digit($parts[0])) {
    shell_exec('ping ' . $parts[0]);
}
