<?php
// ...so printing them is fine, and so is a table no request data reaches.
$db = mysqli_connect('localhost', 'app', 'secret', 'app');
$result = mysqli_query($db, "SELECT name, comment FROM guestbook");
while ($row = mysqli_fetch_assoc($result)) {
    echo "<div>Name: {$row['name']}<br />Message: {$row['comment']}</div>";
}
$events = mysqli_query($db, "SELECT event FROM audit");
while ($e = mysqli_fetch_row($events)) {
    echo "<li>{$e[0]}</li>";
}
