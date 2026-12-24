<?php
// Lab router simulating an upstream patched PHP version header for scanner verification.
header('X-Powered-By: PHP/8.2.35');
header('Server: Apache/2.4 PHP/8.2.35');
header('Content-Type: text/plain');
echo "PHP 8.2.35 (simulated patched header for scanner unit/lab testing)\n";
