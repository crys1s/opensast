<?php
$out = ['name' => $_POST['name']];
echo json_encode($out);                      // expect: SAST-XSS-001
