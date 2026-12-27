<?php
class Store {
    function calc($formula) { eval("\$value = $formula;"); return $value; }   // expect: SAST-CODE-002
}
