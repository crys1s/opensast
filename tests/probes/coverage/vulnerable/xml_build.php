<?php
$name = $_POST['name'];
$xml = simplexml_load_string("<user><name>" . $name . "</name><role>user</role></user>");   // expect: SAST-XMLI-001
$doc = new DOMDocument();
$doc->loadXML("<user><name>$name</name></user>");   // expect: SAST-XMLI-001
