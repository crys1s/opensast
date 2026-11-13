<?php
// E2: a page stores request data in the session...
session_start();
if (isset($_POST['id'])) {
    $_SESSION['id'] = $_POST['id'];
}
$_SESSION['theme'] = 'dark';
