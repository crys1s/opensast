<?php
// E6: a check of the client-sent MIME type is not an allow-list
function save_avatar() {
    $name = $_FILES['avatar']['name'];
    $type = $_FILES['avatar']['type'];
    if ($type == "image/jpeg" || $type == "image/png") {
        $dest = "avatars/" . $name;
        move_uploaded_file($_FILES['avatar']['tmp_name'], $dest);     // expect: SAST-DESIGN-001
    }
}
