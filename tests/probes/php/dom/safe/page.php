<?php
// E5: the same pages, writing the URL only as text, or not at all
$page = <<<EOF
<select name="default">
<script>
    if (document.location.href.indexOf("default=") >= 0) {
        var lang = document.location.href.substring(document.location.href.indexOf("default=") + 8);
        var opt = document.createElement("option");
        opt.textContent = lang;
        document.currentScript.parentNode.appendChild(opt);
    }
    document.write("<option value='English'>English</option>");
</script>
</select>
EOF;
echo $page;
?>
<div id="out"></div>
<script src="/js/app.js"></script>
<script type="text/template"><p>{{ location }}</p></script>
<script>
    document.getElementById("out").textContent = location.hash.substring(1);
</script>
