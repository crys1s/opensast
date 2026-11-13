<?php
// E4: both columns are HTML-escaped before they are stored...
$db = mysqli_connect('localhost', 'app', 'secret', 'app');
if (isset($_POST['btnSign'])) {
    $message = mysqli_real_escape_string($db, htmlspecialchars(trim($_POST['mtxMessage'])));
    $name = mysqli_real_escape_string($db, htmlspecialchars($_POST['txtName']));
    mysqli_query($db, "INSERT INTO guestbook ( comment, name ) VALUES ( '$message', '$name' );");
    // a table that only ever gets server values
    mysqli_query($db, "INSERT INTO audit ( event ) VALUES ( 'signed' );");
}
