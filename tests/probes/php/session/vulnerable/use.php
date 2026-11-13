<?php
// ...and another page trusts it.
session_start();
$conn = mysqli_connect('localhost', 'app', 'secret', 'app');
if (isset($_SESSION['id'])) {
    $id = $_SESSION['id'];
    $query = "SELECT first_name FROM users WHERE user_id = '$id' LIMIT 1;";
    $result = mysqli_query($conn, $query);                   // expect: SAST-SQLI-001
}
// a key only ever set to a constant stays trusted
mysqli_query($conn, "SELECT * FROM prefs WHERE theme = '" . $_SESSION['theme'] . "'");
