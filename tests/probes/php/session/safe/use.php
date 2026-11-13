<?php
session_start();
$conn = mysqli_connect('localhost', 'app', 'secret', 'app');
if (isset($_SESSION['id'])) {
    $id = $_SESSION['id'];
    mysqli_query($conn, "SELECT first_name FROM users WHERE user_id = '$id' LIMIT 1;");
}
mysqli_query($conn, "SELECT * FROM users WHERE name = '" . $_SESSION['user'] . "'");
// a key nobody sets from the request
mysqli_query($conn, "SELECT * FROM logs WHERE sid = '" . $_SESSION['sid'] . "'");
