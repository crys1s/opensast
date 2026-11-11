<?php
// Intentionally vulnerable PHP application used to check CWE coverage. Do not deploy.
session_start();                                                        // CWE-384
$db_password = "Sup3rS3cretPassw0rd!";                                  // CWE-798

$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id); // CWE-89
echo "<h1>Hello " . $_GET['name'] . "</h1>";                            // CWE-79
system("ping -c 1 " . $_GET['host']);                                   // CWE-78
eval($_POST['code']);                                                   // CWE-94
include $_GET['page'] . ".php";                                         // CWE-98
$data = file_get_contents("/var/data/" . $_GET['file']);                // CWE-22, CWE-73
$obj = unserialize($_COOKIE['prefs']);                                  // CWE-502
header("Location: " . $_GET['next']);                                   // CWE-601
header("X-User: " . $_GET['user']);                                     // CWE-113
$ch = curl_init($_GET['url']);                                          // CWE-918
$sock = fsockopen($_GET['host'], 80);                                   // CWE-941
$filter = "(uid=" . $_GET['uid'] . ")";
$sr = ldap_search($ds, "dc=example,dc=com", $filter);                   // CWE-90
$xp = new DOMXPath($dom);
$nodes = $xp->query("//user[name='" . $_GET['user'] . "']");            // CWE-643
sleep($_GET['delay']);                                                  // CWE-400
preg_match($_GET['pattern'], $subject);
mail($_POST['to'], "Hi", "Body");                                       // CWE-20
$isAdmin = $_POST['is_admin'];                                          // CWE-472
move_uploaded_file($_FILES['f']['tmp_name'], "/uploads/" . $_FILES['f']['name']); // CWE-434
$token = rand();                                                        // CWE-338
$keys = openssl_pkey_new(array('private_key_bits' => 1024));            // CWE-326
$doc = new DOMDocument();
$doc->loadXML($xml, LIBXML_NOENT);                                      // CWE-611
$parts = split(",", $csv);                                              // CWE-676
setcookie("sid", $sid, 0, "/", "", true, false);                        // CWE-1004
try {
    risky();
} catch (Exception $e) {
    echo $e->getMessage();                                              // CWE-209
}
