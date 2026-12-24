<?php
// اختياري: استدعاء دوري من cron-job.org أو cPanel كل ٥ دقائق:  https://موقعك/cron.php?key=CRON_KEY
require __DIR__.'/reports.php';
header('Content-Type: text/plain; charset=utf-8');
if(CRON_KEY===''||!hash_equals(CRON_KEY,(string)($_GET['key']??''))){ http_response_code(403); exit('forbidden'); }
try{ $pdo=db(); docs_init($pdo); @set_time_limit(280); $n=report_tick($pdo,true); arch_purge($pdo); echo 'sent: '.$n; }
catch(Throwable $e){ fail_safe($e); http_response_code(500); echo 'error'; }
