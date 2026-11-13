<?php
// E4: a guestbook stores input after SQL escaping only (not HTML escaping)...
$db = mysqli_connect('localhost', 'app', 'secret', 'app');
if (isset($_POST['btnSign'])) {
    $message = mysqli_real_escape_string($db, trim($_POST['mtxMessage']));
    $name = mysqli_real_escape_string($db, str_replace('<script>', '', $_POST['txtName']));
    $query = "INSERT INTO guestbook ( comment, name ) VALUES ( '$message', '$name' );";
    mysqli_query($db, $query);
}
