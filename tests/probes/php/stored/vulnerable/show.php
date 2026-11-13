<?php
// ...and another page prints the rows unescaped.
$db = mysqli_connect('localhost', 'app', 'secret', 'app');
function guestbook($db) {
    $result = mysqli_query($db, "SELECT name, comment FROM guestbook");
    $out = '';
    while ($row = mysqli_fetch_row($result)) {
        $out .= "<div>Name: {$row[0]}<br />Message: {$row[1]}</div>\n";
    }
    return $out;
}
echo guestbook($db);                                         // expect: SAST-XSS-001
