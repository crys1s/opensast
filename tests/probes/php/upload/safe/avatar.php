<?php
// E6: the server chooses the name, with a fixed extension
function save_avatar($user_id) {
    $dest = "avatars/" . bin2hex(random_bytes(16)) . ".jpg";
    move_uploaded_file($_FILES['avatar']['tmp_name'], $dest);
}
