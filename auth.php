<?php
require __DIR__.'/security.php';
require_once __DIR__.'/mail.php';
sec_boot();
function out($a,$c=200){ if(is_array($a)&&!empty($_SESSION['csrf'])) $a['csrf']=$_SESSION['csrf']; http_response_code($c); echo json_encode($a,JSON_UNESCAPED_UNICODE); exit; }
function digits($s){ return nrm_s($s); }
function phone($s){ return preg_replace('/[^\d+]/','',digits($s)); }

function http_post($url,$fields,$headers=[],$json=false,$userpwd=null){
  $body=$json?json_encode($fields):http_build_query($fields);
  if($json) $headers[]='Content-Type: application/json';
  if(function_exists('curl_init')){
    $ch=curl_init($url);
    curl_setopt_array($ch,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>$body,CURLOPT_HTTPHEADER=>$headers,CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>20]);
    if($userpwd) curl_setopt($ch,CURLOPT_USERPWD,$userpwd);
    $r=curl_exec($ch); $code=(int)curl_getinfo($ch,CURLINFO_HTTP_CODE); $err=curl_error($ch); curl_close($ch);
    if($r===false) throw new Exception('تعذر الاتصال بخدمة الرسائل: '.$err);
    return [$code,$r];
  }
  $h=implode("\r\n",$headers).($userpwd?"\r\nAuthorization: Basic ".base64_encode($userpwd):'');
  $ctx=stream_context_create(['http'=>['method'=>'POST','header'=>$h,'content'=>$body,'ignore_errors'=>true,'timeout'=>20]]);
  $r=@file_get_contents($url,false,$ctx);
  if($r===false) throw new Exception('الاستضافة تمنع الاتصال الخارجي (cURL غير متاح)');
  preg_match('/\s(\d{3})\s/',$http_response_header[0]??'',$m);
  return [(int)($m[1]??0),$r];
}
function twilio_send($to,$text,$wa){
  [$c,$r]=http_post('https://api.twilio.com/2010-04-01/Accounts/'.TWILIO_SID.'/Messages.json',['To'=>($wa?'whatsapp:':'').$to,'From'=>($wa?TWILIO_WA_FROM:TWILIO_FROM),'Body'=>$text],[],false,TWILIO_SID.':'.TWILIO_TOKEN);
  if($c!==201){ $j=json_decode($r,true); throw new Exception('Twilio: '.($j['message']??('HTTP '.$c))); }
}
function meta_wa_send($to,$code){
  [$c,$r]=http_post('https://graph.facebook.com/v20.0/'.META_WA_PHONE_ID.'/messages',[
    'messaging_product'=>'whatsapp','to'=>ltrim($to,'+'),'type'=>'template',
    'template'=>['name'=>META_WA_TEMPLATE,'language'=>['code'=>META_WA_LANG],'components'=>[['type'=>'body','parameters'=>[['type'=>'text','text'=>$code]]]]]
  ],['Authorization: Bearer '.META_WA_TOKEN],true);
  if($c<200||$c>=300){ $j=json_decode($r,true); throw new Exception('WhatsApp: '.($j['error']['message']??('HTTP '.$c))); }
}
function send_otp($ad,$channel,$code){
  $text="رمز التحقق لنظام غيابات المعهد: $code (صالح 10 دقائق)";
  if(DEV_MODE){
    $f=__DIR__.'/otp_log.php'; if(!file_exists($f)) file_put_contents($f,"<?php exit; ?>\n");
    file_put_contents($f,date('Y-m-d H:i:s')." | {$ad['username']} | $channel | $code\n",FILE_APPEND); return;
  }
  if($channel==='whatsapp'){ if(WA_PROVIDER==='meta') meta_wa_send($ad['phone'],$code); else twilio_send($ad['phone'],$text,true); }
  elseif($channel==='sms') twilio_send($ad['phone'],$text,false);
  else send_email($ad['email'],'رمز استرجاع كلمة المرور — نظام غيابات المعهد',"مرحباً ".($ad['name']??'')."،\n\nطلبتَ استرجاع كلمة المرور لحسابك في نظام غيابات المعهد.\n\nرمز التحقق: $code\n\nالرمز صالح لمدة 10 دقائق ويُستعمل مرة واحدة. أدخله في صفحة الدخول ثم اختر كلمة مرور جديدة.\nإذا لم تطلب ذلك فتجاهل هذه الرسالة، ولن يتغير شيء في حسابك.");
}
function find($pdo,$ident){
  $i=trim((string)$ident); if($i==='') return null;
  $st=$pdo->prepare('SELECT * FROM admins WHERE username=? OR LOWER(email)=? OR (phone<>\'\' AND phone=?) LIMIT 1');
  $st->execute([$i,strtolower($i),phone($i)]); return $st->fetch(PDO::FETCH_ASSOC)?:null;
}
function login_guard($pdo,$scope,$ident){
  $ks=[rate_key('ip'),rate_key($scope,$ident)]; rate_guard($pdo,$ks); return $ks;
}
function login_fail($pdo,$ks,$msg){
  rate_hit($pdo,$ks[0],40,900,900); rate_hit($pdo,$ks[1],5,900,900); usleep(400000);
  throw new UserErr($msg,401);
}
try{
  $pdo=db();
  $pdo->exec("CREATE TABLE IF NOT EXISTS admins(id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(64) UNIQUE NOT NULL, name VARCHAR(120) NOT NULL, email VARCHAR(190) NOT NULL DEFAULT '', phone VARCHAR(32) NOT NULL DEFAULT '', pass_hash VARCHAR(255) NOT NULL, otp_hash VARCHAR(255) DEFAULT NULL, otp_exp INT NOT NULL DEFAULT 0, otp_tries INT NOT NULL DEFAULT 0) DEFAULT CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci");
  ensure_utf8($pdo,'admins'); admin_level_init($pdo); docs_init($pdo); rate_init($pdo);
  $b=read_json_body();
  $a=(string)($b['action']??'');
  if($a!=='status') csrf_guard();
  $count=(int)$pdo->query('SELECT COUNT(*) FROM admins')->fetchColumn();
  $cu=current_user($pdo);
  $me=($cu&&$cu['role']==='dean')?(int)$cu['id']:null;
  $myLevel=($cu&&$cu['role']==='dean')?(string)($cu['level']??'full'):'';
  $lvl=function($v){ return $v==='view'?'view':'full'; };
  $fullCount=function() use ($pdo){ return (int)$pdo->query("SELECT COUNT(*) FROM admins WHERE level<>'view'")->fetchColumn(); };

  if($a==='status') out(['hasAdmin'=>$count>0,'needSetupKey'=>($count===0&&SETUP_KEY!==''),'loggedIn'=>(bool)$cu,'role'=>$cu['role']??null,'id'=>$cu['id']??null,'shift'=>$cu['shift']??null,'level'=>$cu['level']??null]);

  if($a==='register'){
    if($count>0&&!$me) out(['error'=>'غير مصرح'],403);
    if($count>0&&$myLevel==='view') out(['error'=>'حسابك للمشاهدة فقط ولا يمكنه إضافة مشرفين'],403);
    if($count===0&&SETUP_KEY!==''&&!hash_equals(SETUP_KEY,(string)($b['setup_key']??''))) out(['error'=>'مفتاح الإعداد غير صحيح'],403);
    $name=trim($b['name']??''); $user=trim($b['username']??''); $email=strtolower(trim($b['email']??'')); $ph=phone($b['phone']??''); $pw=digits($b['password']??'');
    if($name===''||mb_strlen($user)<3) out(['error'=>'أدخل الاسم واسم مستخدم من ٣ أحرف على الأقل']);
    if($email==='') out(['error'=>'أدخل البريد الإلكتروني لاسترجاع كلمة المرور']);
    if($email!==''&&!filter_var($email,FILTER_VALIDATE_EMAIL)) out(['error'=>'البريد غير صحيح']);
    if($ph!==''&&!preg_match('/^\+\d{8,15}$/',$ph)) out(['error'=>'الهاتف يجب أن يكون بصيغة دولية مثل +9647701234567']);
    if(strlen($pw)<8) out(['error'=>'كلمة المرور ٨ أحرف على الأقل']);
    $newLevel=($count>0)?$lvl((string)($b['level']??'full')):'full';
    try{ $pdo->prepare('INSERT INTO admins(username,name,email,phone,pass_hash,level) VALUES(?,?,?,?,?,?)')->execute([$user,$name,$email,$ph,password_hash($pw,PASSWORD_DEFAULT),$newLevel]); }
    catch(PDOException $e){ out(['error'=>'اسم المستخدم مستخدم مسبقاً']); }
    if($count===0) start_role('dean',(int)$pdo->lastInsertId());
    out(['ok'=>true]);
  }

  /* ---- دخول العمادة (المشرف) ---- */
  if($a==='login'){
    $u=trim($b['username']??''); $ks=login_guard($pdo,'dean',$u);
    $st=$pdo->prepare('SELECT * FROM admins WHERE username=?'); $st->execute([$u]); $r=$st->fetch(PDO::FETCH_ASSOC);
    if(!$r||!password_verify(digits($b['password']??''),$r['pass_hash'])) login_fail($pdo,$ks,'اسم المستخدم أو كلمة المرور غير صحيحة');
    rate_clear($pdo,$ks[1]); start_role('dean',(int)$r['id']); out(['ok'=>true,'level'=>(($r['level']??'full')==='view'?'view':'full')]);
  }

  /* ---- دخول القسم (يُتحقق من كلمة المرور في السيرفر) ---- */
  if($a==='login_dept'){
    $did=(string)($b['id']??''); $ks=login_guard($pdo,'dept',$did);
    $d=valid_id($did)?doc_get($pdo,'depts',$did):null;
    if(!$d||!pw_check($d['pass']??'',(string)($b['password']??''))) login_fail($pdo,$ks,'بيانات الدخول غير صحيحة');
    if(strpos((string)$d['pass'],'enc1:')!==0){ $e=$d; $e['pass']=pw_enc($d['pass']); doc_put($pdo,'depts',$d['id'],$e); }
    rate_clear($pdo,$ks[1]); start_role('dept',$d['id']); out(['ok'=>true,'role'=>'dept','id'=>$d['id']]);
  }

  /* ---- دخول المدرس / المعيد: نفس الحساب يعمل للدوام الصباحي والمسائي ---- */
  if($a==='login_teacher'){
    $u=nrm_s($b['username']??''); $ks=login_guard($pdo,'teacher',$u);
    $found=null;
    foreach($pdo->query("SELECT id,data FROM docs WHERE col='teachers'") as $r){
      $d=json_decode($r['data'],true);
      if(is_array($d)&&$u!==''&&mb_strtolower(nrm_s($d['username']??''))===mb_strtolower($u)){ $d['id']=$r['id']; $found=$d; break; }
    }
    $ok=$found?pw_check($found['pass']??'',(string)($b['password']??'')):hash_equals('x'.bin2hex(random_bytes(4)),'y');
    if(!$found||!$ok) login_fail($pdo,$ks,'اسم المستخدم أو كلمة المرور غير صحيحة');
    $sh=(string)($b['shift']??'');
    if($sh===''){
      if(shift_needs_choice($found)) out(['error'=>'اختر الدوام (صباحي أو مسائي)','needShift'=>true],400);
      $sh=(string)$found['shift'];
    }
    if(!shift_allowed($found,$sh)) out(['error'=>'هذا الحساب غير مخصص لهذا الدوام'],403);
    if(strpos((string)($found['pass']??''),'enc1:')!==0){ $e=$found; $e['pass']=pw_enc($found['pass']); doc_put($pdo,'teachers',$found['id'],$e); }
    rate_clear($pdo,$ks[1]); start_role('teacher',$found['id'],$sh);
    out(['ok'=>true,'role'=>'teacher','id'=>$found['id'],'shift'=>$sh,'both'=>shift_needs_choice($found)]);
  }
  /* ---- تبديل الدوام داخل الجلسة (للحساب ذي الدوامين) ---- */
  if($a==='set_shift'){
    if(!$cu||$cu['role']!=='teacher') out(['error'=>'غير مصرح'],403);
    $sh=(string)($b['shift']??'');
    if(!shift_allowed($cu['teacher'],$sh)) out(['error'=>'هذا الحساب غير مخصص لهذا الدوام'],403);
    $_SESSION['shift']=$sh; out(['ok'=>true,'shift'=>$sh]);
  }
  if($a==='logout'){ end_session(); out(['ok'=>true]); }

  if($a==='forgot'){
    rate_guard($pdo,[rate_key('forgot-ip')]); rate_hit($pdo,rate_key('forgot-ip'),10,900,900);
    $c0=$b['channel']??''; $ch=in_array($c0,['sms','whatsapp'],true)?$c0:'email'; $r=find($pdo,$b['identifier']??'');
    $gen=['ok'=>true,'message'=>'إذا كان الحساب موجوداً فقد أُرسل رمز التحقق (صالح ١٠ دقائق)'];
    if(!$r) out($gen);
    if($r['otp_exp']-540>time()) out($gen);
    if(($ch!=='email'&&$r['phone']==='')||($ch==='email'&&$r['email']==='')) out($gen);
    $code=(string)random_int(100000,999999);
    try{ send_otp($r,$ch,$code); }catch(Exception $e){ fail_safe($e); out(['error'=>DEV_MODE?$e->getMessage():'تعذر إرسال الرمز، تحقق من إعدادات الإرسال في config.php'],500); }
    $pdo->prepare('UPDATE admins SET otp_hash=?,otp_exp=?,otp_tries=0 WHERE id=?')->execute([password_hash($code,PASSWORD_DEFAULT),time()+600,$r['id']]);
    if(DEV_MODE) $gen['message'].=' — وضع التجربة: الرمز مكتوب في الملف otp_log.php داخل مجلد البرنامج';
    out($gen);
  }
  if($a==='reset'){
    rate_guard($pdo,[rate_key('reset-ip')]); rate_hit($pdo,rate_key('reset-ip'),20,900,900);
    $r=find($pdo,$b['identifier']??''); $code=preg_replace('/\D/','',digits($b['code']??'')); $pw=digits($b['password']??'');
    if(strlen($pw)<8) out(['error'=>'كلمة المرور الجديدة ٨ أحرف على الأقل']);
    if(!$r||!$r['otp_hash']||$r['otp_exp']<time()||$r['otp_tries']>=5) out(['error'=>'الرمز منتهي أو غير صالح، اطلب رمزاً جديداً'],400);
    if(!password_verify($code,$r['otp_hash'])){ $pdo->prepare('UPDATE admins SET otp_tries=otp_tries+1 WHERE id=?')->execute([$r['id']]); out(['error'=>'الرمز غير صحيح'],400); }
    $pdo->prepare('UPDATE admins SET pass_hash=?,otp_hash=NULL,otp_exp=0,otp_tries=0 WHERE id=?')->execute([password_hash($pw,PASSWORD_DEFAULT),$r['id']]);
    out(['ok'=>true]);
  }
  if(!$me) out(['error'=>'انتهت الجلسة، سجّل الدخول مجدداً'],401);
  if($myLevel==='view') out(['error'=>'حسابك للمشاهدة فقط ولا يملك صلاحية إدارة المشرفين'],403);
  if($a==='list') out(['admins'=>$pdo->query("SELECT id,username,name,email,level,IF(phone<>'',CONCAT(LEFT(phone,4),'***',RIGHT(phone,3)),'') AS phone FROM admins ORDER BY id")->fetchAll(PDO::FETCH_ASSOC)]);
  if($a==='update'){
    $id=(int)($b['id']??0); $name=trim($b['name']??''); $user=trim($b['username']??''); $email=strtolower(trim($b['email']??'')); $ph=phone($b['phone']??''); $pw=digits($b['password']??'');
    if($ph===''){ $o=$pdo->prepare('SELECT phone FROM admins WHERE id=?'); $o->execute([$id]); $ph=(string)$o->fetchColumn(); } // ترك الحقل فارغاً = إبقاء الرقم الحالي
    if($name===''||mb_strlen($user)<3) out(['error'=>'أدخل الاسم واسم مستخدم من ٣ أحرف على الأقل']);
    if($email==='') out(['error'=>'أدخل البريد الإلكتروني لاسترجاع كلمة المرور']);
    if($email!==''&&!filter_var($email,FILTER_VALIDATE_EMAIL)) out(['error'=>'البريد غير صحيح']);
    if($ph!==''&&!preg_match('/^\+\d{8,15}$/',$ph)) out(['error'=>'الهاتف يجب أن يكون بصيغة دولية مثل +9647701234567']);
    if($pw!==''&&strlen($pw)<8) out(['error'=>'كلمة المرور ٨ أحرف على الأقل']);
    if(isset($b['level'])){
      $nl=$lvl((string)$b['level']);
      $ol=$pdo->prepare('SELECT level FROM admins WHERE id=?'); $ol->execute([$id]); $old=(string)$ol->fetchColumn();
      if($nl==='view'&&$old!=='view'&&$fullCount()<=1) out(['error'=>'لا يمكن تحويل المشرف الرئيسي الوحيد إلى مشرف فرعي']);
      $pdo->prepare('UPDATE admins SET level=? WHERE id=?')->execute([$nl,$id]);
    }
    try{
      $pdo->prepare('UPDATE admins SET name=?,username=?,email=?,phone=? WHERE id=?')->execute([$name,$user,$email,$ph,$id]);
      if($pw!=='') $pdo->prepare('UPDATE admins SET pass_hash=? WHERE id=?')->execute([password_hash($pw,PASSWORD_DEFAULT),$id]);
    }catch(PDOException $e){ out(['error'=>'اسم المستخدم مستخدم مسبقاً']); }
    out(['ok'=>true]);
  }
  if($a==='delete'){
    $id=(int)($b['id']??0); if($count<=1) out(['error'=>'لا يمكن حذف المشرف الوحيد']); if($id===$me) out(['error'=>'لا يمكنك حذف حسابك الحالي']);
    $ol=$pdo->prepare('SELECT level FROM admins WHERE id=?'); $ol->execute([$id]); if((string)$ol->fetchColumn()!=='view'&&$fullCount()<=1) out(['error'=>'لا يمكن حذف المشرف الرئيسي الوحيد']);
    $pdo->prepare('DELETE FROM admins WHERE id=?')->execute([$id]); out(['ok'=>true]);
  }
  out(['error'=>'bad action'],400);
}catch(UserErr $e){
  $c=(int)$e->getCode(); out(['error'=>$e->getMessage()],$c>=400&&$c<600?$c:400);
}catch(Throwable $e){
  fail_safe($e); out(['error'=>'خطأ في الخادم'],500);
}
