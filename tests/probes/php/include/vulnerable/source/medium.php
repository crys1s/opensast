<?php
// removing "../" and "<script>" is not a defence ("....//", "<scr<script>ipt>")
$file = str_replace(array("../", "..\\"), "", $_GET['page']);
$name = str_replace('<script>', '', $_GET['name']);
$html = "<pre>Hello {$name}</pre>";
