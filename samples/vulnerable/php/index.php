<?php
// Deliberately vulnerable PHP page used to test the scanner.
$conn = mysqli_connect("localhost", "root", "", "app");
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = '$id'");

$host = $_POST['host'];
system("ping -c 1 " . $host);

$page = $_GET['page'];
include($page . ".php");

echo "Hello " . $_GET['name'];
echo "Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES);

$obj = unserialize($_COOKIE['prefs']);

$safe_id = intval($_GET['id']);
mysqli_query($conn, "SELECT * FROM users WHERE id = $safe_id");

$token = md5(rand());
$pass_hash = md5($_POST['password']);
eval($_REQUEST['code']);
header("Location: " . $_GET['next']);
