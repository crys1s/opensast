<?php
function langs(): array { return ['en' => 'English', 'de' => 'Deutsch']; }
function name_valid(string $name): bool {
    if ($name === '' || strlen($name) > 64) return false;
    return (bool)preg_match('/\.(sh|py|txt)$/', $name);
}
function script_path(string $name): string {
    if (name_valid($name)) return '';
    return '/srv/scripts/' . $name;
}
function lang(): string {
    $supported = langs();
    $lang = 'en';
    if (isset($_COOKIE['lang']) || isset($supported[$_COOKIE['lang']])) {
        $lang = $_COOKIE['lang'];
    }
    return $lang;
}
function style(): string {
    $style = $_GET['style'];
    return in_array($style, ['flat', 'plastic'], true) ? 'flat' : $style;
}
$name = (string)($_POST['name'] ?? '');
if (!name_valid($name)) { die('no'); }
readfile('/srv/' . $name);                                        // expect: SAST-PATH-001
$path = script_path((string)$_POST['other']);
readfile($path);                                                  // expect: SAST-PATH-001
include __DIR__ . '/lang/' . lang() . '.php';                     // expect: SAST-INCL-001
echo '<b>' . style() . '</b>';                                    // expect: SAST-XSS-001
if (isset($_SESSION[$_GET['k']])) { readfile('/srv/' . $_GET['k']); }   // expect: SAST-PATH-001
