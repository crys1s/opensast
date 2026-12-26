<?php
function snapshot_file(string $id): ?string
{
    if (!preg_match('/^\d{4}-\d{2}-\d{2}-/', $id)) {
        return null;
    }
    return 'snapshots/' . $id . '.json';
}
$f = snapshot_file((string)$_GET['snapshot']);
if ($f === null) {
    exit;
}
readfile($f); // expect: SAST-PATH-001
