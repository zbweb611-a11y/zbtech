<?php
// ================= طبقة الأمان المشتركة (api.php و auth.php) =================
if(defined('SEC_LOADED')) return;
define('SEC_LOADED',1);
require_once __DIR__.'/config.php';

class UserErr extends Exception{}

function is_https(){
  return (!empty($_SERVER['HTTPS'])&&$_SERVER['HTTPS']!=='off')
    ||(($_SERVER['HTTP_X_FORWARDED_PROTO']??'')==='https')
    ||(($_SERVER['SERVER_PORT']??'')==='443');
}

// ترويسات الأمان + الجلسة + معالجة الأخطاء (لا تُعرض تفاصيل الأخطاء للمستخدم)
function sec_boot(){
  @ini_set('display_errors','0');
  header('Content-Type: application/json; charset=utf-8');
  header('X-Content-Type-Options: nosniff');
  header('X-Frame-Options: DENY');
  header('Referrer-Policy: same-origin');
  header('Cache-Control: no-store, no-cache, must-revalidate');
  header('Pragma: no-cache');
  if(is_https()) header('Strict-Transport-Security: max-age=31536000');
  header_remove('X-Powered-By');
  @ini_set('session.use_strict_mode','1');
  @ini_set('session.use_only_cookies','1');
  $path=rtrim(str_replace('\\','/',dirname($_SERVER['SCRIPT_NAME']??'/')),'/').'/';
  session_set_cookie_params(['lifetime'=>0,'path'=>$path,'secure'=>is_https(),'httponly'=>true,'samesite'=>'Lax']);
  session_name('ABSSID');
  session_start();
  $now=time();
  if(isset($_SESSION['last'])&&($now-$_SESSION['last']>SESSION_IDLE||$now-($_SESSION['started']??$now)>SESSION_MAX)){
    $_SESSION=[]; session_regenerate_id(true);
  }
  $_SESSION['last']=$now;
  if(empty($_SESSION['started'])) $_SESSION['started']=$now;
  if(empty($_SESSION['csrf'])) $_SESSION['csrf']=bin2hex(random_bytes(24));
}

// حماية CSRF: الطلب يجب أن يأتي من نفس الموقع ومعه رمز الجلسة
function csrf_guard(){
  if(($_SERVER['REQUEST_METHOD']??'')!=='POST') return;
  $o=$_SERVER['HTTP_ORIGIN']??'';
  if($o!==''){
    $h=(string)parse_url($o,PHP_URL_HOST); $p=parse_url($o,PHP_URL_PORT);
    $oh=$h.($p?':'.$p:'');
    if(strcasecmp($oh,(string)($_SERVER['HTTP_HOST']??''))!==0) throw new UserErr('طلب مرفوض',403);
  }
  $t=(string)($_SERVER['HTTP_X_CSRF_TOKEN']??'');
  if(empty($_SESSION['csrf'])||!hash_equals($_SESSION['csrf'],$t)) throw new UserErr('csrf',403);
}

function read_json_body(){
  $raw=file_get_contents('php://input',false,null,0,1500000);
  if($raw!==false&&strlen($raw)>=1500000) throw new UserErr('الطلب كبير جداً',413);
  $j=json_decode((string)$raw,true);
  return is_array($j)?$j:[];
}

// ---------- أرقام وتطبيع ----------
function nrm_s($s){
  $s=strtr((string)$s,['٠'=>'0','١'=>'1','٢'=>'2','٣'=>'3','٤'=>'4','٥'=>'5','٦'=>'6','٧'=>'7','٨'=>'8','٩'=>'9','۰'=>'0','۱'=>'1','۲'=>'2','۳'=>'3','۴'=>'4','۵'=>'5','۶'=>'6','۷'=>'7','۸'=>'8','۹'=>'9']);
  $s=preg_replace('/[\x{200E}\x{200F}\x{202A}-\x{202E}]/u','',$s);
  return trim((string)$s);
}
function valid_id($i){ return is_string($i)&&preg_match('/^[A-Za-z0-9_\-]{1,190}$/',$i)===1; }

// ---------- تشفير كلمات مرور الأقسام والمدرسين داخل القاعدة (AES-256-GCM) ----------
function app_key(){
  static $k=null; if($k!==null) return $k;
  $src=(defined('APP_KEY')&&strlen(APP_KEY)>=32)?APP_KEY:('absents|'.DB_NAME.'|'.DB_PASS);
  return $k=hash('sha256',$src,true);
}
function pw_enc($p){
  $p=(string)$p; if($p===''||strpos($p,'enc1:')===0||!function_exists('openssl_encrypt')) return $p;
  $iv=random_bytes(12); $tag='';
  $c=openssl_encrypt($p,'aes-256-gcm',app_key(),OPENSSL_RAW_DATA,$iv,$tag);
  return $c===false?$p:'enc1:'.base64_encode($iv.$tag.$c);
}
function pw_dec($s){
  $s=(string)$s; if(strpos($s,'enc1:')!==0) return $s;
  if(!function_exists('openssl_decrypt')) return '';
  $raw=base64_decode(substr($s,5),true); if($raw===false||strlen($raw)<29) return '';
  $p=openssl_decrypt(substr($raw,28),'aes-256-gcm',app_key(),OPENSSL_RAW_DATA,substr($raw,0,12),substr($raw,12,16));
  return $p===false?'':$p;
}
function pw_check($stored,$given){ return hash_equals(nrm_s(pw_dec($stored)),nrm_s($given)); }

// ---------- مستندات docs ----------
function docs_init($pdo){
  $pdo->exec("CREATE TABLE IF NOT EXISTS docs (col VARCHAR(32) NOT NULL, id VARCHAR(190) NOT NULL, data LONGTEXT NOT NULL, updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, PRIMARY KEY(col,id)) DEFAULT CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci");
  ensure_utf8($pdo,'docs');
}
function doc_get($pdo,$col,$id){
  if(!valid_id((string)$id)) return null;
  $st=$pdo->prepare('SELECT data FROM docs WHERE col=? AND id=?'); $st->execute([$col,(string)$id]);
  $r=$st->fetchColumn(); if($r===false) return null;
  $d=json_decode((string)$r,true); if(!is_array($d)) $d=[]; $d['id']=(string)$id; return $d;
}
function doc_put($pdo,$col,$id,$data){
  unset($data['id']);
  $pdo->prepare('REPLACE INTO docs(col,id,data) VALUES(?,?,?)')->execute([$col,$id,json_encode($data,JSON_UNESCAPED_UNICODE)]);
}

// ---------- الدوام ----------
// shift للحساب: ''(أي دوام) | صباحي | مسائي | both (يعمل في الدوامين بنفس الحساب)
function shift_allowed($t,$shift){
  $s=(string)($t['shift']??'');
  return in_array($shift,['صباحي','مسائي'],true)&&($s===''||$s==='both'||$s===$shift);
}
function shift_needs_choice($t){ $s=(string)($t['shift']??''); return $s===''||$s==='both'; }

// ---------- المستخدم الحالي (يُتحقق منه من القاعدة في كل طلب) ----------
function current_user($pdo){
  $r=$_SESSION['role']??null;
  if($r==='dean'){
    admin_level_init($pdo);
    $st=$pdo->prepare('SELECT id,level FROM admins WHERE id=?'); $st->execute([(int)($_SESSION['admin']??0)]);
    $ar=$st->fetch(PDO::FETCH_ASSOC);
    if($ar) return ['role'=>'dean','id'=>(int)$_SESSION['admin'],'level'=>(($ar['level']??'full')==='view'?'view':'full')];
  }elseif($r==='dept'){
    $d=doc_get($pdo,'depts',$_SESSION['rid']??'');
    if($d) return ['role'=>'dept','id'=>$d['id'],'deptId'=>$d['id']];
  }elseif($r==='teacher'){
    $t=doc_get($pdo,'teachers',$_SESSION['rid']??'');
    if($t&&shift_allowed($t,(string)($_SESSION['shift']??''))) return ['role'=>'teacher','id'=>$t['id'],'deptId'=>(string)($t['deptId']??''),'shift'=>$_SESSION['shift'],'teacher'=>$t];
  }
  if($r!==null){ $_SESSION['role']=null; $_SESSION['rid']=null; $_SESSION['shift']=null; $_SESSION['admin']=null; }
  return null;
}
function start_role($role,$rid,$shift=null){
  session_regenerate_id(true);
  $_SESSION['role']=$role; $_SESSION['rid']=$rid; $_SESSION['shift']=$shift;
  $_SESSION['admin']=$role==='dean'?(int)$rid:null;
  $_SESSION['csrf']=bin2hex(random_bytes(24)); $_SESSION['started']=time(); $_SESSION['mig']=null;
  $_SESSION['tr']=null; $_SESSION['trw']=0;
  try{ traffic_in(db(),$role,$rid,$shift); }catch(Throwable $e){}
}
function end_session(){
  try{ traffic_out(); }catch(Throwable $e){}
  $_SESSION=[];
  if(ini_get('session.use_cookies')){ $p=session_get_cookie_params(); setcookie(session_name(),'',time()-3600,$p['path'],$p['domain'],$p['secure'],$p['httponly']); }
  session_destroy();
}

// ---------- تحديد عدد المحاولات (ضد تخمين كلمات المرور) ----------
function rate_init($pdo){
  $pdo->exec("CREATE TABLE IF NOT EXISTS login_throttle(k CHAR(64) NOT NULL PRIMARY KEY, tries INT NOT NULL DEFAULT 0, first_ts INT NOT NULL DEFAULT 0, locked_until INT NOT NULL DEFAULT 0) DEFAULT CHARSET=utf8mb4");
  if(random_int(1,100)===1) $pdo->prepare('DELETE FROM login_throttle WHERE locked_until<? AND first_ts<?')->execute([time(),time()-86400]);
}
function rate_key($scope,$ident=''){ return hash('sha256',$scope.'|'.mb_strtolower((string)$ident).'|'.($_SERVER['REMOTE_ADDR']??'0')); }
function rate_blocked($pdo,$k){
  $st=$pdo->prepare('SELECT locked_until FROM login_throttle WHERE k=?'); $st->execute([$k]);
  $u=(int)$st->fetchColumn(); return $u>time()?$u-time():0;
}
function rate_hit($pdo,$k,$max,$window,$lock){
  $now=time(); $st=$pdo->prepare('SELECT tries,first_ts FROM login_throttle WHERE k=?'); $st->execute([$k]); $r=$st->fetch(PDO::FETCH_ASSOC);
  if(!$r||$now-(int)$r['first_ts']>$window){ $tries=1; $first=$now; } else { $tries=(int)$r['tries']+1; $first=(int)$r['first_ts']; }
  $locked=$tries>=$max?$now+$lock:0;
  $pdo->prepare('REPLACE INTO login_throttle(k,tries,first_ts,locked_until) VALUES(?,?,?,?)')->execute([$k,$locked?0:$tries,$first,$locked]);
}
function rate_clear($pdo,$k){ $pdo->prepare('DELETE FROM login_throttle WHERE k=?')->execute([$k]); }
function rate_guard($pdo,$keys){
  foreach($keys as $k){ if($s=rate_blocked($pdo,$k)) throw new UserErr('محاولات كثيرة خاطئة، حاول بعد '.max(1,(int)ceil($s/60)).' دقيقة',429); }
}

// ---------- مستوى صلاحية المشرف: full (رئيسي) | view (فرعي: مشاهدة فقط) ----------
function admin_level_init($pdo){
  static $done=false; if($done) return; $done=true;
  try{
    $r=$pdo->query("SHOW COLUMNS FROM admins LIKE 'level'");
    if($r&&!$r->fetch()) $pdo->exec("ALTER TABLE admins ADD COLUMN level VARCHAR(8) NOT NULL DEFAULT 'full'");
  }catch(Throwable $e){}
}

// ---------- حركة المرور: سجل دخول وخروج وآخر نشاط لكل حساب (جدول docs، المجموعة traffic) ----------
function traffic_in($pdo,$role,$rid,$shift=null){
  $kind=$role==='dean'?'adm':($role==='dept'?'dept':'tch'); $now=time();
  $id='t'.bin2hex(random_bytes(8));
  doc_put($pdo,'traffic',$id,['kind'=>$kind,'uid'=>(string)$rid,'in'=>$now,'last'=>$now,'out'=>0,'shift'=>(string)$shift]);
  $_SESSION['tr']=$id; $_SESSION['trw']=$now;
}
function traffic_out(){
  $id=(string)($_SESSION['tr']??''); if($id===''||!valid_id($id)) return;
  $pdo=db(); $d=doc_get($pdo,'traffic',$id);
  if($d){ $d['out']=time(); $d['last']=time(); doc_put($pdo,'traffic',$id,$d); }
}
function traffic_touch($pdo,$cu){
  try{
    $now=time(); $id=(string)($_SESSION['tr']??'');
    if($id===''||!valid_id($id)){ traffic_in($pdo,$cu['role'],$cu['id'],$cu['shift']??null); return; }
    if($now-(int)($_SESSION['trw']??0)<60) return;
    $d=doc_get($pdo,'traffic',$id);
    if(!$d){ traffic_in($pdo,$cu['role'],$cu['id'],$cu['shift']??null); return; }
    $d['last']=$now; doc_put($pdo,'traffic',$id,$d); $_SESSION['trw']=$now;
    if(random_int(1,300)===1) traffic_purge($pdo);
  }catch(Throwable $e){}
}
function traffic_purge($pdo){
  $lim=time()-400*86400; $del=$pdo->prepare('DELETE FROM docs WHERE col=? AND id=?');
  foreach($pdo->query("SELECT id,data FROM docs WHERE col='traffic'")->fetchAll(PDO::FETCH_ASSOC) as $r){
    $d=json_decode($r['data'],true); if(is_array($d)&&(int)($d['last']??0)<$lim) $del->execute(['traffic',$r['id']]);
  }
}

function fail_safe($e){
  error_log('[absents] '.get_class($e).': '.$e->getMessage());
}
