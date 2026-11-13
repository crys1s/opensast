<?php
// E7: a password change on GET with no anti-CSRF token
$db = mysqli_connect('localhost', 'app', 'secret', 'app');
if (isset($_GET['Change'])) {
    $new = md5($_GET['password_new']);
    $user = current_user();
    $sql = "UPDATE users SET password = '$new' WHERE user = '" . $user . "';";
    mysqli_query($db, $sql);                                     // expect: SAST-CSRF-001
}
// a Referer check is not a defence
if (isset($_POST['email']) && stripos($_SERVER['HTTP_REFERER'], $_SERVER['SERVER_NAME']) !== false) {
    mysqli_query($db, "UPDATE users SET email = '" . mysqli_real_escape_string($db, $_POST['email']) . "'");  // expect: SAST-CSRF-001
}
