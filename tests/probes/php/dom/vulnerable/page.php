<?php
// E5: client-side code inside a PHP page writes the URL into the document
$decode = "decodeURI";
$page = <<<EOF
<select name="default">
<script>
    if (document.location.href.indexOf("default=") >= 0) {
        var lang = document.location.href.substring(document.location.href.indexOf("default=") + 8);
        document.write("<option value='" + lang + "'>" + $decode(lang) + "</option>");   // expect: SAST-XSS-001
    }
</script>
</select>
EOF;
echo $page;
?>
<div id="out"></div>
<script>
    document.getElementById("out").innerHTML = location.hash.substring(1);            // expect: SAST-XSS-001
</script>
