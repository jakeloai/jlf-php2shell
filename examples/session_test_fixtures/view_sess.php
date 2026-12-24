<?php
// LFI sink that ALSO calls session_start(). jlf-php2shell omits the session Cookie
// on LFI trigger requests so PHP starts a fresh anonymous session here instead of
// locking or overwriting the poisoned session file.
session_start();
$p = isset($_GET['page']) ? $_GET['page'] : '';
if ($p !== '') { include($p); }
echo "\nEND_VIEW_SESS\n";
