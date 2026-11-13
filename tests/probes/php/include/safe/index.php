<?php
// E1: same layout as the vulnerable twin; the included file checks the input.
define('PAGE_ROOT', './');
require_once PAGE_ROOT . 'source/impossible.php';

if (isset($file))
    include($file);

echo "<div class=\"body\">{$html}</div>";

// an include whose path cannot be worked out is left alone: no finding, no crash
require_once config_dir() . '/settings.php';
echo "<h1>{$title}</h1>";
