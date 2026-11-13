<?php
// E6: the extension of the client's name is checked against an allow-list first
if (isset($_POST['Upload'])) {
    $name = $_FILES['uploaded']['name'];
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    if (in_array($ext, ['jpg', 'jpeg', 'png'], true)) {
        move_uploaded_file($_FILES['uploaded']['tmp_name'], "uploads/" . basename($name));
    }
}
