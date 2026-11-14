<?php
// LDAP, Symfony forms, PHP session (expect: lines must be reported)
$ldap = ldap_connect("ldap.example.com");
$ok = ldap_bind($ldap, $_POST['dn']);                       // expect: SAST-AUTH-004
$ok2 = ldap_bind($ldap, $_POST['dn'], "");                  // expect: SAST-AUTH-004
ini_set('session.cookie_samesite', 'None');                 // expect: SAST-SESS-002
ini_set('session.gc_maxlifetime', 31536000);                // expect: SAST-JWT-004

class TaskType {
    public function configureOptions($resolver) {
        $resolver->setDefaults(['csrf_protection' => false]);  // expect: SAST-AUTHZ-001
    }
}
if (strlen($_POST['password']) < 5) { echo "short"; }      // expect: SAST-AUTH-002
