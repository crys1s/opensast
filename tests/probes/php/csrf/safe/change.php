<?php
// E7: the token is checked before anything changes
session_start();
$db = mysqli_connect('localhost', 'app', 'secret', 'app');
if (isset($_POST['Change'])) {
    if (!hash_equals($_SESSION['csrf_token'], $_POST['user_token'])) {
        exit('bad token');
    }
    $new = password_hash($_POST['password_new'], PASSWORD_DEFAULT);
    mysqli_query($db, "UPDATE users SET password = '$new' WHERE user = 'admin'");
}
