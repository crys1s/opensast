<?php
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$_GET['id']]);
echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
$file = basename($_GET['file']);
readfile("/srv/files/" . $file);
system("ls -la " . escapeshellarg($_GET['dir']));
$hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
$token = bin2hex(random_bytes(32));
