<?php
function folder($email) { return __DIR__ . '/data/' . strtolower($email); }

function show() {
    $email = filter_var($_REQUEST['email'], FILTER_SANITIZE_EMAIL); // keeps ../
    readfile(folder($email)); // expect: SAST-PATH-001
}

function byId() {
    $id = $_REQUEST['id'];
    readfile(__DIR__ . '/data/' . $id . '.json'); // expect: SAST-PATH-001
}
