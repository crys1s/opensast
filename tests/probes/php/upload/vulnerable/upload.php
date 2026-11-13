<?php
// E6: the client chooses the stored name and extension
if (isset($_POST['Upload'])) {
    $target = "uploads/" . basename($_FILES['uploaded']['name']);
    move_uploaded_file($_FILES['uploaded']['tmp_name'], $target);   // expect: SAST-DESIGN-001
}
