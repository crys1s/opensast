<?php
header('Content-Type: application/json');
$out = ['name' => $_POST['name']];
echo json_encode($out);
