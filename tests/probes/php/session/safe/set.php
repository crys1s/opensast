<?php
// E2: the session holds a number, or a value the server chose
session_start();
if (isset($_POST['id'])) {
    $_SESSION['id'] = (int) $_POST['id'];
}
$_SESSION['user'] = 'guest';
