<?php
// ================= قاعدة البيانات =================
// بيانات الاتصال بقاعدة بيانات الاستضافة (ezyro). للتجربة على XAMPP: localhost / root / (فارغ) / attendance
define('DB_HOST','sql103.ezyro.com');
define('DB_NAME','ezyro_43199149_Absentsdpu');
define('DB_USER','ezyro_43199149');
define('DB_PASS','02d52fc3cca5');

// ================= الأمان =================
// مفتاح تشفير كلمات مرور الأقسام والمدرسين داخل القاعدة. احتفظ بنسخة منه: إن ضاع أو تغيّر لن تُفكّ كلمات المرور المشفّرة.
define('APP_KEY','3fb55880f8b365860a20b58c2401f38c440cdd210a4ca2633b4db82335f85100');
// مدة الخمول قبل إنهاء الجلسة (ثوانٍ) وأقصى عمر للجلسة
define('SESSION_IDLE',7200);
define('SESSION_MAX',43200);
// اختياري: ضع كلمة هنا فيُطلب إدخالها عند إنشاء حساب المشرف الأول (يمنع أي شخص من إنشائه قبلك)
define('SETUP_KEY','');
// تقارير الغياب بالبريد: مفتاح استدعاء cron.php (اتركه فارغاً لتعطيله)، ويوم الإرسال الأسبوعي (1=الاثنين ... 4=الخميس ... 7=الأحد)
define('CRON_KEY','');
define('REPORT_DAYS','7,1,2,3,4'); // أيام توزيع الأقسام (1=الاثنين ... 7=الأحد). الافتراضي الأحد-الخميس: 9 أقسام = 2 قسم يومياً تقريباً
define('REPORT_WEEKDAY',4);   // (قديم، لم يعد مستخدماً)
define('REPORT_HOUR',14);
define('REPORT_DAILY_LIMIT',450); // أقصى رسائل يومياً (450 لحساب Gmail المجاني). الباقون يُرسل لهم تلقائياً في اليوم التالي. 0 = بلا حد (SES/Brevo)         // ساعة الإرسال الأسبوعي (14 = 2 ظهراً)
define('REPORT_CRON_BATCH',150);  // عدد الرسائل في كل استدعاء cron (كل 5 دقائق)
date_default_timezone_set('Asia/Baghdad');
// تعطيل عرض الأخطاء للزوار
error_reporting(E_ALL); @ini_set('display_errors','0'); @ini_set('log_errors','1');

// ================= رمز التحقق OTP =================
// تلقائي: تجريبي (يكتب الرمز في otp_log.php) على localhost فقط، وإرسال فعلي على الاستضافة.
// للإرسال الفعلي حتى على جهازك اجعله false
define('DEV_MODE', in_array($_SERVER['SERVER_NAME']??'',['localhost','127.0.0.1','::1'],true));

// ---- البريد الإلكتروني ----
// الطريقة 1 (الأسهل على الاستضافات): اترك SMTP_HOST فارغاً فيُستخدم mail() الخاص بالاستضافة
// الطريقة 2 (أوثق): SMTP، مثل Gmail (smtp.gmail.com / 465 / ssl + كلمة مرور تطبيق) أو Brevo (smtp-relay.brevo.com / 587 / tls)
// إذا فشل SMTP يجرّب البرنامج mail() تلقائياً

define('SMTP_HOST','smtp.gmail.com');

define('SMTP_PORT',465);

define('SMTP_SECURE','ssl');          // ssl أو tls

define('SMTP_USER','gaming0world.1@gmail.com');

define('SMTP_PASS','yrlwolhlcyndcfop');

define('MAIL_FROM_NAME','نظام غيابات المعهد');   // اسم المرسل الظاهر في التقارير (PHPMailer)

define('SMTP_FROM','gaming0world1@gmail.com');   // يفضّل بريداً من نطاق موقعك


 



    

// ---- واتساب ----
// WA_PROVIDER: 'meta' (WhatsApp Cloud API، مجاني للتجربة) أو 'twilio'
define('WA_PROVIDER','meta');
// Meta: أنشئ تطبيقاً في developers.facebook.com وأضف WhatsApp، وقالب رسالة (Template) نصه فيه متغير واحد {{1}} للرمز
define('META_WA_TOKEN','');
define('META_WA_PHONE_ID','');
define('META_WA_TEMPLATE','otp_code');
define('META_WA_LANG','ar');
// Twilio (بديل، وللرسائل النصية SMS أيضاً)
define('TWILIO_SID',''); define('TWILIO_TOKEN','');
define('TWILIO_FROM',''); define('TWILIO_WA_FROM','whatsapp:+14155238886');

function db(){
  static $pdo=null; if($pdo) return $pdo;
  $o=[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::MYSQL_ATTR_INIT_COMMAND=>"SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci"];
  $dsn='mysql:host='.DB_HOST.';dbname='.DB_NAME.';charset=utf8mb4';
  try{ $pdo=new PDO($dsn,DB_USER,DB_PASS,$o); }
  catch(PDOException $e){
    if($e->getCode()==1049||strpos($e->getMessage(),'Unknown database')!==false){ // XAMPP: ينشئ القاعدة تلقائياً
      $p=new PDO('mysql:host='.DB_HOST.';charset=utf8mb4',DB_USER,DB_PASS,$o);
      $p->exec('CREATE DATABASE IF NOT EXISTS `'.DB_NAME.'` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci');
      $pdo=new PDO($dsn,DB_USER,DB_PASS,$o);
    } else throw $e;
  }
  return $pdo;
}

// يحوّل الجدول إلى utf8mb4 إن كان بترميز آخر (يمنع ظهور ؟؟؟ بدل العربية والكردية)
function ensure_utf8($pdo,$t){
  try{
    $st=$pdo->prepare('SELECT TABLE_COLLATION FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?');
    $st->execute([$t]); $c=(string)$st->fetchColumn();
    if($c!==''&&stripos($c,'utf8mb4')!==0) $pdo->exec('ALTER TABLE `'.$t.'` CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci');
  }catch(Exception $e){}
}
