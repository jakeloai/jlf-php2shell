<?php
// Pure LFI sink (no session_start -> no session file locking or rewrite).
$p = isset($_GET['page']) ? $_GET['page'] : '';
if ($p !== '') { include($p); }
echo "\nEND_VIEW\n";
