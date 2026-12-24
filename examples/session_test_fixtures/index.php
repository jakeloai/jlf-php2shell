<?php
session_start();
header('Content-Type: text/html; charset=utf-8');
?>
<!doctype html><html><body>
<p>PHP <?php echo PHP_VERSION; ?> SAPI <?php echo PHP_SAPI; ?></p>
<p>upload_progress=<?php echo ini_get('session.upload_progress.enabled'); ?> cleanup=<?php echo ini_get('session.upload_progress.cleanup'); ?></p>
<a href="/pure_lfi.php?page=welcome">View welcome page</a>
<a href="/login.php">Login</a>
</body></html>
