<?php
// E1: the input is read in source/<level>.php and used here, after the include.
define('PAGE_ROOT', './');
$level = '';
switch ($_COOKIE['security']) {
    case 'low':
        $level = 'low.php';
        break;
    default:
        $level = 'medium.php';
        break;
}
require_once PAGE_ROOT . "source/{$level}";

if (isset($file))
    include($file);                                          // expect: SAST-INCL-001

echo "<div class=\"body\">{$html}</div>";                    // expect: SAST-XSS-001
