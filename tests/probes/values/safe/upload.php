<?php
$up = $_FILES['bundle'];
$data = file_get_contents($up['tmp_name']);
$more = file_get_contents($_FILES['other']['tmp_name']);
$src = "define('USER', " . var_export($_POST['user'], true) . ");";
file_put_contents('config.php', $src);
