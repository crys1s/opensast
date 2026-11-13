<?php
// E7: a write of constants only is not a request-driven change
$db = mysqli_connect('localhost', 'app', 'secret', 'app');
$page = isset($_GET['p']) ? 'set' : 'unset';
mysqli_query($db, "INSERT INTO visits (kind) VALUES ('home')");
