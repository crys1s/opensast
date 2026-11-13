<?php
// E9: failed logins are counted and the account locks
$db = mysqli_connect('localhost', 'app', 'secret', 'app');
if (isset($_POST['Login'])) {
    $user = mysqli_real_escape_string($db, $_POST['username']);
    $pass = md5($_POST['password']);
    $row = mysqli_fetch_assoc(mysqli_query($db, "SELECT failed_login FROM users WHERE user = '$user'"));
    if ($row['failed_login'] < 3) {
        $result = mysqli_query($db, "SELECT * FROM users WHERE user = '$user' AND password = '$pass';");
        if (mysqli_num_rows($result) != 1) {
            mysqli_query($db, "UPDATE users SET failed_login = failed_login + 1 WHERE user = '$user'");
        }
    }
}
