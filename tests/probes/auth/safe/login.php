<?php
// The same code, done safely: nothing here may be reported
$ldap = ldap_connect("ldap.example.com");
if ($_POST['password'] !== '') {
    $ok = ldap_bind($ldap, $_POST['dn'], $_POST['password']);
}
ini_set('session.cookie_samesite', 'Lax');
ini_set('session.gc_maxlifetime', 3600);

class TaskType {
    public function configureOptions($resolver) {
        $resolver->setDefaults(['csrf_protection' => true]);
    }
}
if (strlen($_POST['password']) < 12) { echo "short"; }
