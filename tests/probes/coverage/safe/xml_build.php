<?php
$name = htmlspecialchars($_POST['name'], ENT_XML1 | ENT_QUOTES);
$xml = simplexml_load_string("<user><name>" . $name . "</name><role>user</role></user>");
$doc = new DOMDocument();
$doc->loadXML(file_get_contents('php://input'));
