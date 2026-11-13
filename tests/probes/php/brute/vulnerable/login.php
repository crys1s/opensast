<?php
// E9: a login query with nothing that limits guessing
$db = mysqli_connect('localhost', 'app', 'secret', 'app');
if (isset($_GET['Login'])) {
    $user = mysqli_real_escape_string($db, $_GET['username']);
    $pass = md5($_GET['password']);
    $result = mysqli_query($db, "SELECT * FROM users WHERE user = '$user' AND password = '$pass';");  // expect: SAST-RATE-001
    if (mysqli_num_rows($result) != 1) {
        sleep(2);
    }
}
