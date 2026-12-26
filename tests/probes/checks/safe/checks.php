<?php
function langs(): array { return ['en' => 'English', 'de' => 'Deutsch']; }
function name_valid(string $name): bool {
    if ($name === '' || strlen($name) > 64) return false;
    if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]*$/', $name)) return false;
    return (bool)preg_match('/\.(sh|py|txt)$/', $name);
}
function script_path(string $name): string {
    if (!name_valid($name)) return '';
    return '/srv/scripts/' . $name;
}
function lang(): string {
    static $lang = null;
    if ($lang !== null) return $lang;
    $supported = langs();
    if (isset($_COOKIE['lang']) && isset($supported[$_COOKIE['lang']])) {
        $lang = $_COOKIE['lang'];
    } else {
        $lang = 'en';
    }
    return $lang;
}
function style(): string {
    $style = $_GET['style'];
    return in_array($style, ['flat', 'plastic'], true) ? $style : 'flat';
}
$name = (string)($_POST['name'] ?? '');
if (!name_valid($name)) { die('no'); }
readfile('/srv/' . $name);
$path = script_path((string)$_POST['other']);
if ($path === '') { die('no'); }
readfile($path);
include __DIR__ . '/lang/' . lang() . '.php';
echo '<b>' . style() . '</b>';
$mod = (string)$_POST['module'];
if (!array_key_exists($mod, langs())) { die('no'); }
unlink('/srv/' . $mod);
