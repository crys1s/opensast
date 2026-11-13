<?php
// E8: session-like cookies built from a counter or the time
session_start();
if (!isset($_SESSION['last_id'])) {
    $_SESSION['last_id'] = 0;
}
$_SESSION['last_id']++;
setcookie("appSession", $_SESSION['last_id']);                   // expect: SAST-SESS-001
setcookie("auth_token", md5(time() . "salt"));                    // expect: SAST-SESS-001
$token = uniqid();
setcookie("remember_token", $token);                              // expect: SAST-SESS-001
