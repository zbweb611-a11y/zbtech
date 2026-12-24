<?php
require __DIR__.'/security.php';
require __DIR__.'/reports.php';
sec_boot();

$COLS=['cfg','depts','students','subjects','teachers','absences'];
// الحقول المسموحة لكل مجموعة (أي حقل آخر يُحذف)، ونوع كل حقل
$SPEC=[
  'cfg'=>['pass'=>['pw']],
  'depts'=>['name'=>['s',120],'pass'=>['pw'],'reportsOn'=>['bool'],'reportDay'=>['enum',[0,1,2,3,4,5,6,7]],'reportTime'=>['timeopt']],
  'students'=>['name'=>['s',160],'deptId'=>['id'],'shift'=>['enum',['صباحي','مسائي']],'stage'=>['int',1,2],'semester'=>['int',1,2],'cls'=>['s',40],'grp'=>['s',40],'email'=>['email'],'rdate'=>['dateopt'],'rtime'=>['timeopt']],
  'subjects'=>['name'=>['s',160],'deptId'=>['id'],'shift'=>['enum',['','صباحي','مسائي']],'stage'=>['int',1,2],'semester'=>['int',1,2],'theory'=>['int',0,40],'pract'=>['int',0,40],'tlec'=>['int',1,2],'plec'=>['int',1,2],'kind'=>['enum',['both','theory','pract']],'weeks'=>['int',1,60],'tweeks'=>['enum',[15,30]],'pweeks'=>['enum',[15,30]],'teacherId'=>['idopt'],'assistantIds'=>['ids']],
  'teachers'=>['name'=>['s',120],'username'=>['s',64],'pass'=>['pw'],'deptId'=>['id'],'kind'=>['enum',['teacher','assistant']],'shift'=>['enum',['','صباحي','مسائي','both']],'stage'=>['int',0,2],'semester'=>['int',0,2]],
  'absences'=>['studentId'=>['id'],'deptId'=>['id'],'subjectId'=>['id'],'type'=>['enum',['theory','pract']],'hours'=>['num',0.5,24],'date'=>['date'],'shift'=>['enum',['صباحي','مسائي']],'teacherId'=>['idopt'],'status'=>['enum',['absent','excused']]],
];
$REQ=[
  'cfg'=>[],
  'depts'=>['name','pass'],
  'students'=>['name','deptId','shift','stage','semester'],
  'subjects'=>['name','deptId','stage','semester'],
  'teachers'=>['name','username','pass','deptId','kind'],
  'absences'=>['studentId','deptId','subjectId','type','hours','date','shift','status'],
];

function lec_hours($s,$type){ $T=(float)($type==='theory'?($s['theory']??0):($s['pract']??0)); $n=((int)($type==='theory'?($s['tlec']??1):($s['plec']??1))===2)?2:1; return round($T/$n,2); }
function deny($m='غير مصرح لك بهذا الإجراء'){ throw new UserErr($m,403); }

// تنظيف وفحص حقول المستند حسب المواصفة
function clean_doc($col,$d){
  global $SPEC;
  $out=[]; $spec=$SPEC[$col];
  foreach($d as $k=>$v){
    if($col==='students'&&is_string($k)&&preg_match('/^pl_[A-Za-z0-9_\-]{1,190}$/',$k)){ $out[$k]=(bool)$v; continue; }
    if(!isset($spec[$k])) continue;
    $t=$spec[$k];
    switch($t[0]){
      case 's': $out[$k]=mb_substr(trim(is_scalar($v)?(string)$v:''),0,$t[1]); break;
      case 'id': if(!valid_id((string)$v)) throw new UserErr('بيانات غير صالحة: '.$k); $out[$k]=(string)$v; break;
      case 'idopt':
        if($v===''||$v===null){ $out[$k]=''; break; }
        if(!valid_id((string)$v)) throw new UserErr('بيانات غير صالحة: '.$k); $out[$k]=(string)$v; break;
      case 'ids':
        $a=[]; foreach((array)$v as $i){ if(!valid_id((string)$i)) throw new UserErr('بيانات غير صالحة: '.$k); $a[]=(string)$i; }
        $out[$k]=array_slice(array_values(array_unique($a)),0,60); break;
      case 'int': if(!is_numeric($v)||(int)$v<$t[1]||(int)$v>$t[2]) throw new UserErr('قيمة غير صالحة: '.$k); $out[$k]=(int)$v; break;
      case 'num': if(!is_numeric($v)||$v<=0||$v>$t[2]) throw new UserErr('قيمة غير صالحة: '.$k); $out[$k]=0+$v; break;
      case 'enum': if(!in_array($v,$t[1],true)) throw new UserErr('قيمة غير صالحة: '.$k); $out[$k]=$v; break;
      case 'date':
        if(!is_string($v)||!preg_match('/^\d{4}-\d{2}-\d{2}$/',$v)||!checkdate((int)substr($v,5,2),(int)substr($v,8,2),(int)substr($v,0,4))) throw new UserErr('تاريخ غير صالح');
        $out[$k]=$v; break;
      case 'email':
        $x=strtolower(trim(is_scalar($v)?(string)$v:'')); if($x===''){ $out[$k]=''; break; }
        if(strlen($x)>190||!filter_var($x,FILTER_VALIDATE_EMAIL)) throw new UserErr('البريد الإلكتروني غير صحيح'); $out[$k]=$x; break;
      case 'dateopt':
        if($v===''||$v===null){ $out[$k]=''; break; }
        if(!is_string($v)||!preg_match('/^\d{4}-\d{2}-\d{2}$/',$v)||!checkdate((int)substr($v,5,2),(int)substr($v,8,2),(int)substr($v,0,4))) throw new UserErr('تاريخ غير صالح');
        $out[$k]=$v; break;
      case 'timeopt':
        if($v===''||$v===null){ $out[$k]=''; break; }
        if(!is_string($v)||!preg_match('/^([01]\d|2[0-3]):[0-5]\d$/',$v)) throw new UserErr('وقت غير صالح');
        $out[$k]=$v; break;
      case 'bool': $out[$k]=(bool)$v; break;
      case 'pw':
        $x=nrm_s(is_scalar($v)?(string)$v:''); if(strlen($x)<4||strpos($x,'enc1:')===0) throw new UserErr('كلمة المرور قصيرة'); $out[$k]=$x; break;
    }
  }
  if(isset($out['username'])) $out['username']=nrm_s($out['username']);
  if((isset($out['name'])&&$out['name']==='')||(isset($out['username'])&&$out['username']==='')) throw new UserErr('أكمل الحقول');
  return $out;
}
function need_fields($col,$d){
  global $REQ; foreach($REQ[$col] as $k) if(!isset($d[$k])||$d[$k]==='') throw new UserErr('أكمل الحقول');
}
function username_taken($pdo,$user,$exceptId){
  $u=mb_strtolower(nrm_s($user));
  foreach($pdo->query("SELECT id,data FROM docs WHERE col='teachers'") as $r){
    if($r['id']===$exceptId) continue;
    $d=json_decode($r['data'],true); if(is_array($d)&&mb_strtolower(nrm_s($d['username']??''))===$u) return true;
  }
  return false;
}
// تكرار الاسم مسموح بين الأقسام؛ أما اسم المستخدم فيجب أن يكون فريداً، وكذلك لا يُقبل اسم + كلمة مرور مطابقان لحساب آخر
function teacher_conflict($pdo,$new,$exceptId){
  $u=mb_strtolower(nrm_s($new['username']??'')); $n=mb_strtolower(nrm_s($new['name']??'')); $p=nrm_s(pw_dec((string)($new['pass']??'')));
  foreach($pdo->query("SELECT id,data FROM docs WHERE col='teachers'") as $r){
    if($r['id']===$exceptId) continue;
    $d=json_decode($r['data'],true); if(!is_array($d)) continue;
    if($u!==''&&mb_strtolower(nrm_s($d['username']??''))===$u) return 'اسم المستخدم مستخدم في حساب آخر (قد يكون في قسم آخر)، اكتب اسم مستخدم غير مكرر';
    if($p!==''&&$n!==''&&mb_strtolower(nrm_s($d['name']??''))===$n&&nrm_s(pw_dec((string)($d['pass']??'')))===$p) return 'بيانات مشتبه بها: يوجد حساب بنفس الاسم وكلمة المرور نفسها، اكتب كلمة مرور أخرى';
  }
  return '';
}
// المواد المسندة لحساب مدرس (نظري) أو معيد (عملي)
function teacher_subjects($pdo,$t){
  $asst=($t['kind']??'')==='assistant'; $out=[];
  foreach($pdo->query("SELECT id,data FROM docs WHERE col='subjects'") as $r){
    $s=json_decode($r['data'],true); if(!is_array($s)||($s['deptId']??'')!==($t['deptId']??'')) continue;
    $ok=$asst?(in_array($t['id'],(array)($s['assistantIds']??[]),true)&&(int)($s['pract']??0)>0)
             :(($s['teacherId']??'')===$t['id']&&(int)($s['theory']??0)>0);
    if($ok){ $s['id']=$r['id']; $out[$r['id']]=$s; }
  }
  return $out;
}

try{
  $pdo=db();
  docs_init($pdo);
  $cu=current_user($pdo);
  if($cu) traffic_touch($pdo,$cu);
  $method=$_SERVER['REQUEST_METHOD']??'GET';

  /* ===== قراءة البيانات: كل دور يرى ما يخصه فقط ===== */
  if($method==='GET'){
    $out=array_fill_keys($COLS,[]);
    $role=$cu['role']??null; $dept=$cu['deptId']??'';
    $mySubs=($role==='teacher')?teacher_subjects($pdo,$cu['teacher']):[];
    $view=($role==='dean'&&($cu['level']??'full')==='view');
    $mig=($role==='dean'&&!$view&&empty($_SESSION['mig']));
    foreach($pdo->query("SELECT col,id,data FROM docs") as $r){
      $c=$r['col']; if(!isset($out[$c])) continue;
      $d=json_decode($r['data'],true); if(!is_array($d)) $d=[];
      $d['id']=$r['id'];
      if($role==='dean'){
        if(in_array($c,['depts','teachers'],true)&&isset($d['pass'])){
          // تحويل كلمات المرور القديمة (نص صريح) إلى مشفّرة مرة واحدة
          if($mig&&$d['pass']!==''&&strpos((string)$d['pass'],'enc1:')!==0){ $e=$d; $e['pass']=pw_enc($d['pass']); doc_put($pdo,$c,$r['id'],$e); }
          $d['pass']=$view?'':pw_dec($d['pass']);
        }
        if($c==='cfg') unset($d['pass']);
        $out[$c][]=$d; continue;
      }
      if($c==='depts'){
        if($role===null||$r['id']===$dept){ $o=['id'=>$r['id'],'name'=>$d['name']??'']; if($role==='dept') $o['reportsOn']=!empty($d['reportsOn']); $out[$c][]=$o; }
        continue;
      }
      if($role==='dept'){
        if(in_array($c,['students','subjects','teachers','absences'],true)&&($d['deptId']??'')===$dept){
          if($c==='teachers') $d['pass']=pw_dec($d['pass']??'');
          $out[$c][]=$d;
        }
        continue;
      }
      if($role==='teacher'){
        if(($d['deptId']??'')!==$dept) continue;
        if($c==='students'){ unset($d['email'],$d['nowQ'],$d['rdate'],$d['lastSent'],$d['lastWk'],$d['lastSch'],$d['rtry']); $out[$c][]=$d; }
        elseif($c==='subjects'){ if(isset($mySubs[$r['id']])) $out[$c][]=$d; }
        elseif($c==='teachers'){ if($r['id']===$cu['id']){ unset($d['pass']); $out[$c][]=$d; } }
        elseif($c==='absences'){ if(isset($mySubs[$d['subjectId']??''])) $out[$c][]=$d; }
      }
    }
    if($mig) $_SESSION['mig']=1;
    $uiD=doc_get($pdo,'meta','ui')?:[]; $uiV=(string)($uiD['v']??'0');
    if((string)($_GET['uv']??'')!==$uiV) $out['_ui']=['v'=>$uiV,'labels'=>(object)($uiD['labels']??[]),'img'=>(object)array_intersect_key((array)($uiD['img']??[]),['logo'=>1]),'skin'=>(string)($uiD['skin']??''),'layout'=>(object)($uiD['layout']??[])];
    $msgs=[];
    if($role){ foreach($pdo->query("SELECT id,data FROM docs WHERE col='msgs'") as $r0){ $m0=json_decode($r0['data'],true); if(!is_array($m0)) continue; $m0['id']=$r0['id'];
      if($role==='dean'||($role==='dept'&&($m0['fromRole']??'')==='dept'&&($m0['deptId']??'')===$dept)||($role==='teacher'&&($m0['fromId']??'')===$cu['id'])) $msgs[]=$m0; }
      usort($msgs,function($x,$y){ return strcmp($y['ts']??'',$x['ts']??''); }); }
    $out['msgs']=array_slice($msgs,0,300);
    $out['_me']=$cu?['role'=>$role,'id'=>$cu['id'],'shift'=>$cu['shift']??null,'level'=>$cu['level']??null]:null;
    if($role==='dean'||$role==='dept'){ $dm=report_dept_day_map($pdo); foreach($out['depts'] as &$dq){ $dq['reportDayEff']=$dm[$dq['id']]??0; $dq['reportTimeEff']=rp_dept_time($dq); } unset($dq);
      $mm=doc_get($pdo,'meta','rep')?:[]; $keep=['lastRun','lastSent','due','cnt','day','limitHit']; if($role==='dean') $keep=array_merge($keep,['lastErr','nStu','nMail','nNoAbs']); $out['_rep']=array_intersect_key($mm,array_flip($keep)); }
    echo json_encode($out,JSON_UNESCAPED_UNICODE);
    // الإرسال التلقائي للتقارير (يُشغَّل مرة كل ٥ دقائق كحد أقصى بعد إرسال الرد)
    if(function_exists('fastcgi_finish_request')) @fastcgi_finish_request();
    try{ @set_time_limit(60); report_tick($pdo); }catch(Throwable $e){ fail_safe($e); }
    try{ arch_purge($pdo); }catch(Throwable $e){ fail_safe($e); }
    exit;
  }

  /* ===== الكتابة ===== */
  csrf_guard();
  if(!$cu) throw new UserErr('انتهت الجلسة، سجّل الدخول مجدداً',401);
  $role=$cu['role'];
  if($role==='dean'&&($cu['level']??'full')==='view') deny('هذا الحساب للمشاهدة فقط، لا يملك صلاحية التعديل أو الحذف أو الإرسال');
  $b=read_json_body();
  $col=$b['col']??''; $op=$b['op']??'';
  if(!in_array($col,$COLS,true)) throw new UserErr('bad collection');
  if(!in_array($op,['add','set','update','delete','deleteMany','sendReport','runReports','queueReports','listArch','restoreArch','purgeArch','rollover','traffic','saveUiLabels','saveUiImg','saveUiTheme','saveUiLayout','sendMsg','replyMsg','markMsgs','delMsg'],true)) throw new UserErr('bad op');
  /* ===== المحادثات: رسائل الأقسام والمدرسين/المعيدين إلى مسؤول المشروع (العمادة) ===== */
  if(in_array($op,['sendMsg','replyMsg','markMsgs','delMsg'],true)){
    $now=date('Y-m-d H:i:s');
    if($op==='sendMsg'){
      if(!in_array($role,['dept','teacher'],true)) deny();
      $text=mb_substr(trim((string)($b['text']??'')),0,2000); if($text==='') throw new UserErr('اكتب الرسالة أولاً');
      $me=$cu['id']; $cnt=0;
      foreach($pdo->query("SELECT data FROM docs WHERE col='msgs'") as $r0){ $m0=json_decode($r0['data'],true); if(is_array($m0)&&($m0['fromId']??'')===$me&&strtotime($m0['ts']??'')>time()-3600) $cnt++; }
      if($cnt>=10) throw new UserErr('أرسلت رسائل كثيرة خلال ساعة، حاول لاحقاً');
      $dd=doc_get($pdo,'depts',$cu['deptId'])?:[];
      if($role==='dept'){
        $name='قسم '.($dd['name']??''); $kind='dept';
        $shift=in_array(($b['shift']??''),['صباحي','مسائي'],true)?$b['shift']:''; $st=(int)($b['stage']??0); $stage=in_array($st,[1,2],true)?(string)$st:'';
      }else{
        $t=$cu['teacher']; $name=(string)($t['name']??''); $kind=($t['kind']??'')==='assistant'?'assistant':'teacher'; $shift=(string)($cu['shift']??'');
        $st=(int)($t['stage']??0);
        if($st>0) $stage=(string)$st; else { $ss=[]; foreach(teacher_subjects($pdo,$t) as $sj) $ss[(int)($sj['stage']??0)]=1; unset($ss[0]); ksort($ss); $stage=implode(',',array_keys($ss)); }
      }
      $id=bin2hex(random_bytes(8));
      doc_put($pdo,'msgs',$id,['fromRole'=>$role,'fromId'=>$me,'deptId'=>$cu['deptId'],'deptName'=>(string)($dd['name']??''),'name'=>$name,'kind'=>$kind,'shift'=>$shift,'stage'=>$stage,'text'=>$text,'ts'=>$now,'reply'=>'','repTs'=>'','dRead'=>false,'sRead'=>true]);
      echo json_encode(['ok'=>true,'id'=>$id]); exit;
    }
    if($op==='markMsgs'){
      foreach($pdo->query("SELECT id,data FROM docs WHERE col='msgs'") as $r0){ $m0=json_decode($r0['data'],true); if(!is_array($m0)) continue; $ch=false;
        if($role==='dean'&&empty($m0['dRead'])){ $m0['dRead']=true; $ch=true; }
        elseif($role!=='dean'&&($m0['fromId']??'')===$cu['id']&&($m0['reply']??'')!==''&&empty($m0['sRead'])){ $m0['sRead']=true; $ch=true; }
        if($ch) doc_put($pdo,'msgs',$r0['id'],$m0); }
      echo json_encode(['ok'=>true]); exit;
    }
    if($role!=='dean') deny();
    $mid=(string)($b['id']??''); $m1=valid_id($mid)?doc_get($pdo,'msgs',$mid):null; if(!$m1) throw new UserErr('الرسالة غير موجودة',404);
    if($op==='delMsg'){ $pdo->prepare('DELETE FROM docs WHERE col=? AND id=?')->execute(['msgs',$mid]); echo json_encode(['ok'=>true]); exit; }
    $rt=mb_substr(trim((string)($b['text']??'')),0,2000); if($rt==='') throw new UserErr('اكتب الرد أولاً');
    $m1['reply']=$rt; $m1['repTs']=$now; $m1['sRead']=false; $m1['dRead']=true; doc_put($pdo,'msgs',$mid,$m1);
    echo json_encode(['ok'=>true]); exit;
  }
  if($op==='traffic'){ // حركة المرور: دخول/خروج/مدة استخدام كل حساب (العمادة الرئيسية فقط)
    if($role!=='dean') deny();
    $now=time(); $A=[];
    $mk=function($kind,$uid,$role2,$name,$user,$dept,$extra=[]) use (&$A){ $A[$kind.':'.$uid]=array_merge(['kind'=>$kind,'role'=>$role2,'uid'=>(string)$uid,'name'=>$name,'username'=>$user,'deptId'=>$dept,'logins'=>0,'secs'=>0,'lastIn'=>0,'lastSeen'=>0,'online'=>false],$extra); };
    try{ foreach($pdo->query("SELECT id,username,name,level FROM admins") as $r) $mk('adm',$r['id'],(($r['level']??'full')==='view'?'subadmin':'admin'),(string)$r['name'],(string)$r['username'],''); }catch(Throwable $e){}
    foreach($pdo->query("SELECT id,data FROM docs WHERE col IN('depts','teachers')") as $r){ $d=json_decode($r['data'],true); if(!is_array($d)) continue;
      if(isset($d['username'])) $mk('tch',$r['id'],(($d['kind']??'')==='assistant'?'assistant':'teacher'),(string)($d['name']??''),(string)$d['username'],(string)($d['deptId']??''));
      else $mk('dept',$r['id'],'dept','قسم '.(string)($d['name']??''),'',$r['id']); }
    $S=[];
    foreach($pdo->query("SELECT id,data FROM docs WHERE col='traffic'") as $r){ $d=json_decode($r['data'],true); if(!is_array($d)) continue;
      $k=($d['kind']??'').':'.($d['uid']??''); if(!isset($A[$k])) continue;
      $in=(int)($d['in']??0); $out=(int)($d['out']??0); $last=max((int)($d['last']??0),$in); $end=$out>0?$out:$last;
      $A[$k]['logins']++; $A[$k]['secs']+=max(0,$end-$in); $A[$k]['lastIn']=max($A[$k]['lastIn'],$in); $A[$k]['lastSeen']=max($A[$k]['lastSeen'],$end);
      $live=($out===0&&$now-$last<=300); if($live) $A[$k]['online']=true;
      $S[]=['name'=>$A[$k]['name'],'role'=>$A[$k]['role'],'deptId'=>$A[$k]['deptId'],'in'=>$in,'end'=>$end,'out'=>$out>0,'live'=>$live,'shift'=>(string)($d['shift']??'')];
    }
    usort($S,function($x,$y){ return $y['in']<=>$x['in']; });
    echo json_encode(['ok'=>true,'now'=>$now,'accounts'=>array_values($A),'sessions'=>array_slice($S,0,200)],JSON_UNESCAPED_UNICODE); exit;
  }
  if($role==='teacher'&&($col!=='absences'||!in_array($op,['set','delete'],true))) deny();
  if($op==='saveUiLabels'||$op==='saveUiImg'||$op==='saveUiTheme'||$op==='saveUiLayout'){
    if($role!=='dean') deny();
    $ui=doc_get($pdo,'meta','ui')?:[];
    if($op==='saveUiLabels'){
      $in=is_array($b['labels']??null)?$b['labels']:[]; $o=[];
      foreach($in as $k=>$v){ if(!is_string($k)||!is_string($v)) continue; $k=trim($k); $v=trim($v); if($k===''||$v===''||mb_strlen($k)>120||mb_strlen($v)>120) continue; $o[$k]=$v; if(count($o)>500) break; }
      $ui['labels']=$o;
    }elseif($op==='saveUiLayout'){
      $in=is_array($b['layout']??null)?$b['layout']:[]; $o=[];
      foreach(['login','dean','dept','teacher'] as $k){ $v=(string)($in[$k]??''); if(!preg_match('/^[a-z0-9]{0,16}$/',$v)) throw new UserErr('مخطط غير صالح'); if($v!==''&&$v!=='orig') $o[$k]=$v; }
      $ui['layout']=$o;
    }elseif($op==='saveUiTheme'){
      $sk=(string)($b['skin']??'');
      if(!preg_match('/^[a-z0-9]{0,16}$/',$sk)) throw new UserErr('سمة غير صالحة');
      $ui['skin']=($sk==='teal')?'':$sk;
    }else{
      $r=(string)($b['role']??''); if($r!=='logo') throw new UserErr('دور غير صالح');
      $img=(string)($b['img']??''); $im=is_array($ui['img']??null)?$ui['img']:[];
      if($img===''){ unset($im[$r]); }
      else{ if(strlen($img)>250000||!preg_match('/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+\/=]+$/',$img)) throw new UserErr('صورة غير صالحة أو كبيرة'); $im[$r]=$img; }
      $ui['img']=array_intersect_key($im,['logo'=>1]); // صور الأدوار القديمة أُلغيت
    }
    $ui['v']=(string)round(microtime(true)*1000); doc_put($pdo,'meta','ui',$ui);
    echo json_encode(['ok'=>true,'v'=>$ui['v']]); exit;
  }
  if(in_array($op,['listArch','restoreArch','purgeArch','rollover'],true)){
    if($role!=='dean') deny();
    $rows=function() use ($pdo){ return $pdo->query("SELECT id,data FROM docs WHERE col='arch'")->fetchAll(PDO::FETCH_ASSOC); };
    if($op==='listArch'){
      $B=[];
      foreach($rows() as $r0){ $d=json_decode($r0['data'],true); if(!is_array($d)) continue; if(($d['kind']??'del')==='chg') continue; $k=(string)($d['bid']??'');
        if(!isset($B[$k])) $B[$k]=['bid'=>$k,'at'=>0,'kind'=>$d['kind']??'del','n'=>0,'cols'=>[],'note'=>'','labels'=>[],'dept'=>(string)($d['dept']??'')];
        $B[$k]['n']++; $B[$k]['at']=max($B[$k]['at'],(int)($d['at']??0)); $cc=(string)($d['col']??''); $B[$k]['cols'][$cc]=($B[$k]['cols'][$cc]??0)+1;
        if(($d['note']??'')!=='') $B[$k]['note']=(string)$d['note'];
        if(count($B[$k]['labels'])<3&&($d['label']??'')!=='') $B[$k]['labels'][]=(string)$d['label'];
      }
      $L=array_values($B); usort($L,function($x,$y){ return $y['at']<=>$x['at']; });
      echo json_encode(['ok'=>true,'items'=>array_slice($L,0,200)],JSON_UNESCAPED_UNICODE); exit;
    }
    if($op==='restoreArch'||$op==='purgeArch'){
      $bid=(string)($b['bid']??''); if(!preg_match('/^[A-Za-z0-9_\-]{1,60}$/',$bid)) throw new UserErr('معرّف غير صالح');
      $n=0; $sk=0; $del=$pdo->prepare('DELETE FROM docs WHERE col=? AND id=?');
      foreach($rows() as $r0){ $d=json_decode($r0['data'],true); if(!is_array($d)||($d['bid']??'')!==$bid) continue;
        if($op==='restoreArch'){
          $col2=(string)($d['col']??''); $oid=(string)($d['oid']??''); if(!in_array($col2,['students','subjects','teachers','absences','depts'],true)||!valid_id($oid)){ $del->execute(['arch',$r0['id']]); continue; }
          if(($d['kind']??'del')==='chg'){ $cur=doc_get($pdo,$col2,$oid); $f=(string)($d['field']??'');
            if($cur&&in_array($f,['stage','semester'],true)&&(int)($cur[$f]??0)===(int)($d['new']??0)){ $cur[$f]=(int)$d['old']; doc_put($pdo,$col2,$oid,$cur); $n++; } else $sk++;
          }else{ if(!doc_get($pdo,$col2,$oid)&&is_array($d['doc']??null)){ doc_put($pdo,$col2,$oid,$d['doc']); $n++; } else $sk++; }
        }else $n++;
        $del->execute(['arch',$r0['id']]);
      }
      echo json_encode(['ok'=>true,'restored'=>$n,'skipped'=>$sk]); exit;
    }
    // rollover: تحويل المرحلة 1→2 أو الفصل 1→2
    $field=(string)($b['field']??''); if(!in_array($field,['stage','semester'],true)) throw new UserErr('حقل غير صالح');
    $dept=(string)($b['dept']??''); $dn='كل الأقسام';
    if($dept!==''){ $dd0=valid_id($dept)?doc_get($pdo,'depts',$dept):null; if(!$dd0) throw new UserErr('القسم غير موجود',404); $dn=(string)($dd0['name']??''); }
    $shift=(string)($b['shift']??'both'); if(!in_array($shift,['both','صباحي','مسائي'],true)) throw new UserErr('دوام غير صالح');
    $cols=array_values(array_intersect((array)($b['cols']??[]),['students','subjects','teachers'])); if(!$cols) throw new UserErr('اختر الجداول');
    $note='تحويل '.($field==='stage'?'المرحلة الأولى إلى الثانية':'الفصل الأول إلى الثاني').' — '.$dn.' — '.($shift==='both'?'الدوامان':'دوام '.$shift);
    $bid='r'.bin2hex(random_bytes(6)); $counts=[];
    foreach($cols as $col2){ $cnt=0;
      foreach($pdo->query("SELECT id FROM docs WHERE col='".$col2."'")->fetchAll(PDO::FETCH_COLUMN) as $id2){
        $d=doc_get($pdo,$col2,$id2); if(!$d) continue;
        if($dept!==''&&($d['deptId']??'')!==$dept) continue;
        if((int)($d[$field]??0)!==1) continue;
        if($shift!=='both'){ $ds=(string)($d['shift']??'');
          if($col2==='teachers'){ if(!($ds===$shift||$ds==='both'||$ds==='')) continue; }
          elseif($col2==='subjects'){ if(!($ds===$shift||$ds==='')) continue; }
          elseif($ds!==$shift) continue; }
        $d[$field]=2; // التحويل لا يُؤرشف: الأرشيف للمحذوفات فقط
 doc_put($pdo,$col2,$id2,$d); $cnt++;
      }
      $counts[$col2]=$cnt;
    }
    echo json_encode(['ok'=>true,'counts'=>$counts]); exit;
  }
  if($op==='queueReports'){ // إرسال التقارير الآن لدوام ومرحلة محددين
    if(!in_array($role,['dean','dept'],true)) deny();
    $did=$role==='dept'?$cu['deptId']:(string)($b['deptId']??'');
    if(!valid_id($did)||!doc_get($pdo,'depts',$did)) throw new UserErr('القسم غير موجود',404);
    $sh=(string)($b['shift']??''); $sg=(int)($b['stage']??0);
    if(($sh!==''&&!in_array($sh,['صباحي','مسائي'],true))||($sg!==0&&!in_array($sg,[1,2],true))) throw new UserErr('اختيار غير صالح'); // فارغ = كل الدوامات والمراحل
    if(!report_in_window()) throw new UserErr('إرسال التقارير متاح فقط من ١٥ أيلول إلى ١ أيار');
    $q=0; $ne=0;
    foreach($pdo->query("SELECT id FROM docs WHERE col='students'")->fetchAll(PDO::FETCH_COLUMN) as $sid){
      $s=doc_get($pdo,'students',$sid);
      if(!$s||($s['deptId']??'')!==$did||($sh!==''&&($s['shift']??'')!==$sh)||($sg!==0&&(int)($s['stage']??0)!==$sg)) continue;
      $em=trim((string)($s['email']??'')); if($em===''||!filter_var($em,FILTER_VALIDATE_EMAIL)){ $ne++; continue; }
      $s['nowQ']=date('Y-m-d H:i'); unset($s['rtry']); doc_put($pdo,'students',$sid,$s); $q++;
    }
    @set_time_limit(120); $sent=$q?report_tick($pdo,true):0;
    echo json_encode(['ok'=>true,'queued'=>$q,'noEmail'=>$ne,'sent'=>$sent]); exit;
  }
  if($op==='runReports'){
    if($role!=='dean') deny();
    @set_time_limit(120); $n=report_tick($pdo,true);
    echo json_encode(['ok'=>true,'sent'=>$n]); exit;
  }
  if($op==='sendReport'){
    if($col!=='students'||!in_array($role,['dean','dept'],true)) deny();
    $sid=(string)($b['id']??''); $stu=valid_id($sid)?doc_get($pdo,'students',$sid):null;
    if(!$stu) throw new UserErr('الطالب غير موجود',404);
    if($role==='dept'&&($stu['deptId']??'')!==$cu['deptId']) deny();
    if(!report_in_window()) throw new UserErr('إرسال التقارير متاح فقط من ١٥ أيلول إلى ١ أيار');
    $ctx=report_ctx($pdo); send_student_report($ctx,$stu);
    $stu['lastSent']=date('Y-m-d'); unset($stu['rtry']); doc_put($pdo,'students',$sid,$stu);
    echo json_encode(['ok'=>true]); exit;
  }
  if($role==='dept'&&$col==='cfg') deny();
  if($role==='dept'&&$col==='depts'){ // القسم يتحكم بتفعيل التقارير لقسمه فقط
    if($op!=='update'||(string)($b['id']??'')!==$cu['deptId']) deny();
    $dd=doc_get($pdo,'depts',$cu['deptId']); if(!$dd) throw new UserErr('غير موجود',404);
    $on=!empty($b['data']['reportsOn']);
    if($on&&!report_in_window()) throw new UserErr('تفعيل التقارير متاح فقط من ١٥ أيلول إلى ١ أيار');
    $dd['reportsOn']=$on; doc_put($pdo,'depts',$cu['deptId'],$dd);
    echo json_encode(['ok'=>true,'id'=>$cu['deptId']]); exit;
  }

  if($op==='deleteMany'){
    $bid=preg_match('/^[A-Za-z0-9]{1,40}$/',(string)($b['bid']??''))?(string)$b['bid']:'b'.bin2hex(random_bytes(6)); $n=0;
    foreach(array_slice((array)($b['ids']??[]),0,5000) as $i){
      $i=(string)$i; if(!valid_id($i)) continue;
      if($role==='dept'){ $ex0=doc_get($pdo,$col,$i); if(!$ex0||($ex0['deptId']??'')!==$cu['deptId']) continue; }
      arch_del($pdo,$col,$i,$bid); $n++;
    }
    echo json_encode(['ok'=>true,'deleted'=>$n]); exit;
  }

  $id=($op==='add')?bin2hex(random_bytes(8)):(string)($b['id']??'');
  if(!valid_id($id)) throw new UserErr('missing id');
  $ex=($op==='add')?null:doc_get($pdo,$col,$id);
  $in=is_array($b['data']??null)?$b['data']:[];

  /* ---- مدرس / معيد: تسجيل الغياب فقط، وكل القواعد تُفرض من السيرفر ---- */
  if($role==='teacher'){
    $t=$cu['teacher']; $mySubs=teacher_subjects($pdo,$t);
    if($ex!==null&&(($ex['deptId']??'')!==$cu['deptId']||!isset($mySubs[$ex['subjectId']??'']))) deny();
    if($op==='delete'){
      if($ex!==null) $pdo->prepare('DELETE FROM docs WHERE col=? AND id=?')->execute([$col,$id]);
      echo json_encode(['ok'=>true,'id'=>$id]); exit;
    }
    $c=clean_doc('absences',$in);
    $s=$mySubs[$c['subjectId']??'']??null; if(!$s) deny('هذه المادة غير مسندة إليك');
    $asst=($t['kind']??'')==='assistant'; $sh=$cu['shift'];
    if(($s['shift']??'')!==''&&$s['shift']!==$sh) deny('هذه المادة ليست في هذا الدوام');
    $stu=doc_get($pdo,'students',$c['studentId']??'');
    if(!$stu||($stu['deptId']??'')!==$cu['deptId']||($stu['shift']??'')!==$sh||(int)($stu['stage']??0)!==(int)$s['stage']||(int)($stu['semester']??0)!==(int)$s['semester']) deny('الطالب لا يتبع هذه المادة والدوام');
    $date=$c['date']??''; if($date===''||$date>date('Y-m-d',time()+86400)) throw new UserErr('تاريخ غير صالح');
    $type=$asst?'pract':'theory';
    $final=['studentId'=>$stu['id'],'deptId'=>$cu['deptId'],'subjectId'=>$s['id'],'type'=>$type,'hours'=>lec_hours($s,$type),'date'=>$date,'shift'=>$sh,'teacherId'=>$t['id'],'status'=>($c['status']??'absent')==='excused'?'excused':'absent'];
    if($id!==$date.'_'.$s['id'].'_'.$type.'_'.$stu['id'].'_'.($sh==='صباحي'?'m':'e')) deny();
    doc_put($pdo,'absences',$id,$final);
    echo json_encode(['ok'=>true,'id'=>$id]); exit;
  }

  /* ---- العمادة والقسم ---- */
  if($ex!==null&&$role==='dept'&&($ex['deptId']??'')!==$cu['deptId']) deny();
  if($op==='delete'){
    if($ex!==null) arch_del($pdo,$col,$id,'b'.bin2hex(random_bytes(6)));
    echo json_encode(['ok'=>true,'id'=>$id]); exit;
  }
  $c=clean_doc($col,$in);
  if($role==='dept'){
    if($op==='update'){ if(isset($c['deptId'])&&$c['deptId']!==$cu['deptId']) deny(); }
    else $c['deptId']=$cu['deptId'];
  }
  if($col==='depts'&&!empty($c['reportsOn'])&&!report_in_window()) throw new UserErr('تفعيل التقارير متاح فقط من ١٥ أيلول إلى ١ أيار');
  if($op==='update'){
    if($ex===null) throw new UserErr('غير موجود',404);
    $new=array_merge($ex,$c); unset($new['id']);
  }else{
    $new=$c;
    if($col==='teachers'&&$ex!==null&&!isset($new['pass'])&&isset($ex['pass'])) $new['pass']=$ex['pass']; // بقاء كلمة المرور إن لم تُرسل
    if($col==='absences'&&!isset($new['status'])) $new['status']='absent';
    need_fields($col,$new);
  }
  if($col==='subjects'&&isset($new['kind'])){ // مادة نظري فقط: العملي 0 وبالعكس
    if($new['kind']==='theory') $new['pract']=0; elseif($new['kind']==='pract') $new['theory']=0;
  }
  if($role==='dept'&&($new['deptId']??'')!==$cu['deptId']) deny();
  if($col==='teachers'&&(isset($c['username'])||isset($c['pass']))){ $cm=teacher_conflict($pdo,$new,$id); if($cm!=='') throw new UserErr($cm); }
  if($col==='absences'&&$role==='dept'){
    $s0=doc_get($pdo,'subjects',$new['subjectId']??''); $st0=doc_get($pdo,'students',$new['studentId']??'');
    if(!$s0||!$st0||($s0['deptId']??'')!==$cu['deptId']||($st0['deptId']??'')!==$cu['deptId']) deny();
  }
  if(in_array($col,['depts','teachers','cfg'],true)&&isset($new['pass'])) $new['pass']=pw_enc($new['pass']);
  doc_put($pdo,$col,$id,$new);
  echo json_encode(['ok'=>true,'id'=>$id]);
}catch(UserErr $e){
  $c=(int)$e->getCode(); http_response_code($c>=400&&$c<600?$c:400);
  echo json_encode(['error'=>$e->getMessage()],JSON_UNESCAPED_UNICODE);
}catch(Throwable $e){
  fail_safe($e); http_response_code(500); echo json_encode(['error'=>'خطأ في الخادم'],JSON_UNESCAPED_UNICODE);
}
