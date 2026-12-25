<?php
function each_value($v, $fn) { $fn($v); }

each_value($_GET['c'], function ($x) {
    system($x);   // expect: SAST-CMDI-001
});
each_value($_GET['d'], 'system');   // expect: SAST-CMDI-001
