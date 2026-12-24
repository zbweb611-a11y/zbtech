<?php
// دوال إرسال البريد (مشتركة بين auth.php وتقارير الطلاب)
if(defined('MAIL_LOADED')) return;
define('MAIL_LOADED',1);
require_once __DIR__.'/config.php';
function smtp_send($to,$subject,$body){
  $s=@stream_socket_client((SMTP_SECURE==='ssl'?'ssl://':'').SMTP_HOST.':'.SMTP_PORT,$en,$es,10);
  if(!$s) throw new Exception('تعذر الاتصال بخادم البريد');
  $rd=function() use($s){ $r=''; while(($l=fgets($s,515))!==false){ $r.=$l; if(strlen($l)<4||$l[3]===' ') break; } return $r; };
  $cmd=function($c,$ok) use($s,$rd){ fwrite($s,$c."\r\n"); $r=$rd(); if(strpos($r,(string)$ok)!==0) throw new Exception('SMTP: '.trim($r)); };
  $rd(); $cmd('EHLO localhost',250);
  if(SMTP_SECURE==='tls'){ $cmd('STARTTLS',220); stream_socket_enable_crypto($s,true,STREAM_CRYPTO_METHOD_TLS_CLIENT); $cmd('EHLO localhost',250); }
  $cmd('AUTH LOGIN',334); $cmd(base64_encode(SMTP_USER),334); $cmd(base64_encode(SMTP_PASS),235);
  $cmd('MAIL FROM:<'.SMTP_FROM.'>',250); $cmd('RCPT TO:<'.$to.'>',250); $cmd('DATA',354);
  $msg="From: ".mail_from_hdr()."\r\nTo: $to\r\nSubject: =?UTF-8?B?".base64_encode($subject)."?=\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n".chunk_split(base64_encode($body))."\r\n.";
  $cmd($msg,250); fwrite($s,"QUIT\r\n"); fclose($s);
}
// ترويسة المرسل: يظهر الاسم (MAIL_FROM_NAME) بدل العنوان في أغلب برامج البريد
function mail_from_hdr(){ $n=defined('MAIL_FROM_NAME')?(string)MAIL_FROM_NAME:''; return $n!==''?'=?UTF-8?B?'.base64_encode($n).'?= <'.SMTP_FROM.'>':SMTP_FROM; }
// تحميل مكتبة PHPMailer إن وُجدت في مجلد PHPMailer/src (أو عبر composer: vendor/autoload.php)
function phpmailer_available(){
  if(class_exists('PHPMailer\\PHPMailer\\PHPMailer',false)) return true;
  $d=__DIR__.'/PHPMailer/src/';
  if(is_file($d.'PHPMailer.php')&&is_file($d.'SMTP.php')&&is_file($d.'Exception.php')){ require_once $d.'Exception.php'; require_once $d.'PHPMailer.php'; require_once $d.'SMTP.php'; return true; }
  if(is_file(__DIR__.'/vendor/autoload.php')){ require_once __DIR__.'/vendor/autoload.php'; return class_exists('PHPMailer\\PHPMailer\\PHPMailer'); }
  return false;
}
function phpmailer_send($to,$subject,$body){
  $m=new PHPMailer\PHPMailer\PHPMailer(true);
  $m->CharSet='UTF-8'; $m->Encoding='base64'; $m->Timeout=15;
  if(SMTP_HOST!==''){
    $m->isSMTP(); $m->Host=SMTP_HOST; $m->Port=(int)SMTP_PORT; $m->SMTPAuth=(SMTP_USER!=='');
    $m->Username=SMTP_USER; $m->Password=SMTP_PASS;
    $m->SMTPSecure=SMTP_SECURE==='ssl'?PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_SMTPS:(SMTP_SECURE==='tls'?PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_STARTTLS:'');
  }
  $m->setFrom(SMTP_FROM,defined('MAIL_FROM_NAME')?MAIL_FROM_NAME:'نظام غيابات المعهد');
  $m->addAddress($to); $m->Subject=$subject; $m->isHTML(false); $m->Body=$body;
  $m->send();
}
function send_email($to,$subject,$body){
  $err=null;
  if(phpmailer_available()){ try{ phpmailer_send($to,$subject,$body); return; }catch(Throwable $e){ $err='PHPMailer: '.$e->getMessage(); } }
  if(SMTP_HOST!==''){ try{ smtp_send($to,$subject,$body); return; }catch(Exception $e){ $err=$e->getMessage(); } }
  $h="MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nFrom: ".mail_from_hdr();
  if(@mail($to,'=?UTF-8?B?'.base64_encode($subject).'?=',$body,$h)) return;
  throw new Exception('تعذر إرسال البريد'.($err?' ('.$err.')':'').' — اضبط SMTP في config.php');
}
