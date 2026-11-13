<?php
// E0: per-element checks after explode(). Every expect: line must be reported.

// only two of the four octets are checked: the other two reach the shell unchecked
$target = $_REQUEST['ip'];
$octet = explode(".", $target);
if (is_numeric($octet[0]) && is_numeric($octet[1]) && sizeof($octet) == 4) {
    $target = $octet[0] . '.' . $octet[1] . '.' . $octet[2] . '.' . $octet[3];
    shell_exec('ping -c 4 ' . $target);                      // expect: SAST-CMDI-001
}

// the check holds inside the if only: after it, the element is unchecked again
$parts = explode(".", $_GET['ip']);
if (is_numeric($parts[0])) {
    echo "first octet ok";
}
shell_exec('ping ' . $parts[0]);                             // expect: SAST-CMDI-001

// a check on one path of an outer branch does not cover the other path
$hosts = explode(",", $_GET['hosts']);
if ($_GET['mode'] == 'strict') {
    if (ctype_digit($hosts[0])) {
        echo "numeric";
    }
}
shell_exec('ping ' . $hosts[0]);                             // expect: SAST-CMDI-001
