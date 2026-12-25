<?php
function each_value($v, $fn) { $fn($v); }

each_value("ls", function ($x) {
    system($x);
});
each_value($_GET['c'], function ($x) {
    echo htmlspecialchars($x);
});
each_value($_GET['d'], 'strlen');
