<?php
$c = $_GET['c'];
if (!in_array($c, ['ls', 'pwd'], true)) { abort(400); }
system($c);
