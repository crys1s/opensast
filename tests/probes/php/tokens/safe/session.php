<?php
// E8: a CSPRNG part makes the value unguessable; other cookies are not session tokens
setcookie("appSession", bin2hex(random_bytes(20)), time() + 3600, "/", "", true, true);
setcookie("auth_token", hash('sha256', random_bytes(32) . time()));
setcookie("lang", time());
