<?php
function abort($code) { error_log($code); }
$c = $_GET['c'];
if (!in_array($c, ['ls', 'pwd'], true)) { abort(400); }
system($c);   // expect: SAST-CMDI-001
