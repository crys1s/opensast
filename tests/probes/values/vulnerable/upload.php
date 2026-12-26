<?php
$up = $_FILES['bundle'];
$data = file_get_contents('/srv/' . $up['name']);       // expect: SAST-PATH-001
var_export($_POST['user']);                             // expect: SAST-XSS-001
