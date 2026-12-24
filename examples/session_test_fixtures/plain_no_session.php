<?php
// Intentionally NO session_start() call. PHP's pre-script upload_progress handler
// still writes session files on multipart POST (with PHPSESSID), even though no
// Set-Cookie header is returned. Used to test writer discovery beyond session pages.
header('Content-Type: text/plain');
echo "plain-no-session-ok\n";
