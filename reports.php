<?php
// ================= تقارير غياب الطلاب بالبريد الإلكتروني =================
if(defined('REPORTS_LOADED')) return;
define('REPORTS_LOADED',1);
require_once __DIR__.'/security.php';
require_once __DIR__.'/mail.php';
@date_default_timezone_set('Asia/Baghdad');
if(!defined('REPORT_WEEKDAY')) define('REPORT_WEEKDAY',4);   // يوم الإرسال الأسبوعي: 1=الاثنين ... 4=الخميس ... 7=الأحد
if(!defined('REPORT_DAYS')) define('REPORT_DAYS','7,1,2,3,4');   // أيام الإرسال لتوزيع الأقسام (1=الاثنين ... 7=الأحد): الأحد-الخميس
if(!defined('REPORT_HOUR')) define('REPORT_HOUR',14);          // ساعة الإرسال الأسبوعي (14 = الثانية ظهراً بتوقيت بغداد)
if(!defined('REPORT_BATCH')) define('REPORT_BATCH',30);      // أقصى عدد رسائل في الدورة عند التشغيل التلقائي من الموقع
if(!defined('REPORT_CRON_BATCH')) define('REPORT_CRON_BATCH',150); // أقصى عدد رسائل في كل استدعاء من cron.php      // أقصى عدد رسائل في كل دورة (لحماية حدود الاستضافة)
if(!defined('REPORT_DAILY_LIMIT')) define('REPORT_DAILY_LIMIT',0);  // أقصى عدد رسائل في اليوم الواحد (0 = بلا حد) مثلاً 450 لحساب Gmail
if(!defined('CRON_KEY')) define('CRON_KEY','');

// الإرسال مسموح فقط من ١٥ أيلول إلى ١ أيار من كل عام
function report_in_window($ts=null){ $md=(int)date('md',$ts??time()); return $md>=915||$md<=501; }

function rp_kind($s){ $k=$s['kind']??''; if(in_array($k,['both','theory','pract'],true)) return $k; $t=(float)($s['theory']??0); $p=(float)($s['pract']??0); return ($t>0&&$p>0)?'both':($t>0?'theory':'pract'); }
// إجمالي الساعات = ساعات النظري + ساعات العملي (بدون أسابيع)
function subj_total($s){
  $k=rp_kind($s); return ($k==='pract'?0:(float)($s['theory']??0))+($k==='theory'?0:(float)($s['pract']??0));
}
// النسبة = (ساعات غياب النظري + العملي) × 5 ÷ (ساعات النظري + العملي للمادة)
function rp_pct($h,$s){ $t=subj_total($s); return $t>0?$h*5/$t:0; }
// حتى 5%: إنذار أول | حتى 9.9%: إنذار ثانٍ | حتى 14.9%: تسجيل تعهد | 15% فأكثر: الفصل
function rp_level($h,$s){ if($h<=0) return 0; $p=rp_pct($h,$s); return $p<=5?1:($p<10?2:($p<15?3:4)); }
function rp_fmt($n){ return rtrim(rtrim(number_format((float)$n,1,'.',''),'0'),'.'); }

// توزيع الأقسام على أيام الأسبوع: كل قسم له يوم إرسال (تلقائي بالتناوب أو يحدده العميد بالحقل reportDay)
function rp_days(){ $d=array_values(array_filter(array_map('intval',explode(',',REPORT_DAYS)),function($x){ return $x>=1&&$x<=7; })); return $d?$d:[7,1,2,3,4]; }
function report_dept_day_map_from($depts){
  $days=rp_days(); $ids=array_keys($depts); sort($ids,SORT_STRING); $map=[]; $i=0;
  foreach($ids as $id){ $o=(int)($depts[$id]['reportDay']??0); if($o>=1&&$o<=7){ $map[$id]=$o; continue; } $map[$id]=$days[$i%count($days)]; $i++; }
  return $map;
}
function report_dept_day_map($pdo){
  $d=[]; foreach($pdo->query("SELECT id,data FROM docs WHERE col='depts'") as $r){ $x=json_decode($r['data'],true); $d[$r['id']]=is_array($x)?$x:[]; }
  return report_dept_day_map_from($d);
}

function rp_minutes($t){ $p=explode(':',(string)$t); return (int)($p[0]??0)*60+(int)($p[1]??0); }
// وقت إرسال القسم: reportTime إن حُدد وإلا REPORT_HOUR:00 (الافتراضي 14:00)
function rp_dept_time($d){ $t=(string)($d['reportTime']??''); return preg_match('/^([01]\d|2[0-3]):[0-5]\d$/',$t)?$t:sprintf('%02d:00',(int)REPORT_HOUR); }

function report_ctx($pdo){
  $c=['subjects'=>[],'abs'=>[],'depts'=>[]];
  foreach($pdo->query("SELECT col,id,data FROM docs WHERE col IN('subjects','absences','depts')") as $r){
    $d=json_decode($r['data'],true); if(!is_array($d)) continue; $d['id']=$r['id'];
    if($r['col']==='subjects') $c['subjects'][$r['id']]=$d;
    elseif($r['col']==='depts') $c['depts'][$r['id']]=$d;
    else $c['abs'][$d['studentId']??''][]=$d;
  }
  return $c;
}
function report_has_abs($ctx,$stu){ return !empty($ctx['abs'][$stu['id']]); }

function build_report($ctx,$stu){
  $LT=['—','إنذار أول','إنذار ثانٍ','تسجيل تعهد','الفصل من الدراسة'];
  $dept=$ctx['depts'][$stu['deptId']??'']['name']??'';
  $L=[]; $L[]='السلام عليكم '.($stu['name']??'').'،'; $L[]='';
  $L[]='تقرير الغيابات — نظام غيابات المعهد'; $L[]='القسم: '.$dept.' | الدوام: '.($stu['shift']??'').' | المرحلة: '.($stu['stage']??'').' | الفصل: '.($stu['semester']??'');
  $L[]='تاريخ التقرير: '.date('Y-m-d'); $L[]=str_repeat('-',30);
  $sumH=0; $sumT=0; $any=false;
  $subs=array_filter($ctx['subjects'],function($s) use($stu){
    return ($s['deptId']??'')===($stu['deptId']??'')&&(int)($s['stage']??0)===(int)($stu['stage']??0)&&(int)($s['semester']??0)===(int)($stu['semester']??0)&&(($s['shift']??'')===''||$s['shift']===($stu['shift']??''));
  });
  usort($subs,function($a,$b){ return strcmp($a['name']??'',$b['name']??''); });
  $abs=$ctx['abs'][$stu['id']]??[];
  foreach($subs as $s){
    $mine=array_values(array_filter($abs,function($a) use($s){ return ($a['subjectId']??'')===$s['id']; }));
    if(!$mine) continue; $any=true;
    usort($mine,function($a,$b){ return strcmp($a['date']??'',$b['date']??''); });
    $h=0; $days=[]; $exc=[];
    foreach($mine as $a){
      $hh=(float)($a['hours']??0); $ty=($a['type']??'')==='pract'?'عملي':'نظري';
      if(($a['status']??'absent')==='excused'){ $exc[]=($a['date']??'').' ('.$ty.')'; continue; }
      $h+=$hh; $days[]=($a['date']??'').' ('.$ty.' — '.rp_fmt($hh).' ساعة)';
    }
    $tot=subj_total($s); $sumH+=$h; $sumT+=$tot;
    $L[]='المادة: '.($s['name']??'');
    $L[]='  ساعات الغياب: '.rp_fmt($h).($tot>0?' من '.rp_fmt($tot).' ساعة (نظري + عملي) — نسبة الغياب: '.rp_fmt($h*100/$tot).'%':'');
    if(rp_level($h,$s)>0) $L[]='  الحالة: '.$LT[rp_level($h,$s)];
    if($days) $L[]='  أيام الغياب: '.implode('، ',$days);
    if($exc) $L[]='  أيام الإجازة (لا تُحتسب): '.implode('، ',$exc);
    $L[]='';
  }
  if(!$any) $L[]='لا توجد غيابات مسجلة عليك حتى الآن.';
  elseif($sumT>0) $L[]='النسبة الإجمالية للغياب: '.rp_fmt($sumH*100/$sumT).'% ('.rp_fmt($sumH).' ساعة من '.rp_fmt($sumT).')';
  $L[]=''; $L[]='هذه رسالة آلية، للاستفسار راجع قسمك.';
  return implode("\n",$L);
}

function send_student_report($ctx,$stu){
  $em=strtolower(trim((string)($stu['email']??'')));
  if($em===''||!filter_var($em,FILTER_VALIDATE_EMAIL)) throw new UserErr('لا يوجد بريد إلكتروني صالح لهذا الطالب');
  try{ send_email($em,'تقرير الغيابات — '.($stu['name']??''),build_report($ctx,$stu)); }
  catch(Exception $e){ fail_safe($e); throw new UserErr($e->getMessage(),500); }
}

// دورة الإرسال التلقائي: أسبوعياً لكل قسم في يومه ووقته + حسب التاريخ والوقت المحدد لكل طالب
function report_tick($pdo,$force=false){
  if(!report_in_window()) return 0;
  $st=doc_get($pdo,'meta','rep')?:[];
  if(!$force&&time()-(int)($st['last']??0)<300) return 0;
  $got=(int)$pdo->query("SELECT GET_LOCK('abs_report_tick',0)")->fetchColumn(); if(!$got) return 0;
  $sent=0; $errs=[]; $dueN=0; $nStu=0; $nMail=0; $nNoAbs=0; $limitHit=false;
  $today=date('Y-m-d'); $cnt=(($st['day']??'')===$today)?(int)($st['cnt']??0):0;
  try{
    $dl=(int)REPORT_DAILY_LIMIT;
    if($dl>0&&$cnt>=$dl){ $limitHit=true; }
    else{
      $ctx=report_ctx($pdo);
      // أسبوع الإرسال يبدأ يوم الأحد (الأحد=0 ... السبت=6)
      $wk=date('o-W',time()+86400); $pos=((int)date('N'))%7; $nowm=(int)date('G')*60+(int)date('i'); $dmap=report_dept_day_map_from($ctx['depts']);
      $limit=$force?(int)REPORT_CRON_BATCH:(int)REPORT_BATCH; if($dl>0) $limit=min($limit,$dl-$cnt);
      $cands=[];
      foreach($pdo->query("SELECT id,data FROM docs WHERE col='students'") as $row){
        $s=json_decode($row['data'],true); if(!is_array($s)) continue; $s['id']=$row['id']; $nStu++;
        $em=trim((string)($s['email']??'')); if($em===''||!filter_var($em,FILTER_VALIDATE_EMAIL)) continue; $nMail++;
        $nq=!empty($s['nowQ']);
        if(($s['rtry']??'')===$today&&!$nq) continue;
        $rd=(string)($s['rdate']??''); $rt=(string)($s['rtime']??''); $rtm=rp_minutes($rt!==''?$rt:sprintf('%02d:00',(int)REPORT_HOUR)); $rk=$rd.' '.($rt!==''?$rt:'-');
        $sch=($rd!==''&&($rd<$today||($rd===$today&&$nowm>=$rtm))&&($s['lastSch']??'')!==$rk);
        $did=$s['deptId']??''; $dm=$ctx['depts'][$did]??null; $has=isset($dmap[$did]); $dd=(int)($dmap[$did]??0)%7;
        $reached=$has&&$dm&&!empty($dm['reportsOn'])&&($s['lastWk']??'')!==$wk&&($pos>$dd||($pos===$dd&&$nowm>=rp_minutes(rp_dept_time($dm))));
        $hasAbs=report_has_abs($ctx,$s);
        if($reached&&!$hasAbs) $nNoAbs++;
        $late=$reached&&$hasAbs&&$pos>$dd; $ontime=$reached&&$hasAbs&&$pos===$dd;
        if(!$sch&&!$late&&!$ontime&&!$nq) continue;
        $cands[]=['s'=>$s,'sch'=>$sch,'nq'=>$nq,'wk'=>($late||$ontime),'rank'=>$nq?-1:($late?0:($ontime?1:2)),'rk'=>$rk];
      }
      $dueN=count($cands);
      usort($cands,function($a,$b){ return $a['rank']<=>$b['rank']; });
      foreach($cands as $c){
        if($sent>=$limit) break;
        $s=$c['s'];
        try{
          send_student_report($ctx,$s); $sent++;
          if($c['nq']) unset($s['nowQ']); if($c['sch']) $s['lastSch']=$c['rk']; if($c['wk']) $s['lastWk']=$wk; $s['lastSent']=$today; unset($s['rtry']);
        }catch(Throwable $e){ $s['rtry']=$today; if($c['nq']) unset($s['nowQ']); $errs[]=$e->getMessage(); }
        $id=$s['id']; $fresh=doc_get($pdo,'students',$id)?:$s;
        foreach(['lastSch','lastWk','lastSent','rtry','nowQ'] as $k){ if(array_key_exists($k,$s)) $fresh[$k]=$s[$k]; else unset($fresh[$k]); }
        doc_put($pdo,'students',$id,$fresh);
      }
    }
  }finally{
    $m=doc_get($pdo,'meta','rep')?:[];
    $m['last']=time(); $m['day']=$today; $m['cnt']=$cnt+$sent; $m['lastRun']=date('Y-m-d H:i'); $m['lastSent']=$sent; $m['due']=$dueN;
    $m['nStu']=$nStu; $m['nMail']=$nMail; $m['nNoAbs']=$nNoAbs; $m['limitHit']=$limitHit; $m['lastErr']=$errs?mb_substr((string)$errs[0],0,300):'';
    doc_put($pdo,'meta','rep',$m);
    $pdo->query("SELECT RELEASE_LOCK('abs_report_tick')");
  }
  return $sent;
}


// ================= الأرشيف: كل ما يُحذف يُحفظ 30 يوماً ثم يُمسح نهائياً =================
function arch_put($pdo,$bid,$col,$id,$doc,$kind='del',$extra=[]){
  $aid='a'.substr(md5($bid.'|'.$col.'|'.$id.'|'.$kind),0,24); unset($doc['id']);
  $d=['bid'=>$bid,'at'=>time(),'kind'=>$kind,'col'=>$col,'oid'=>$id,'dept'=>(string)(($doc['deptId']??($col==='depts'?$id:''))),'label'=>mb_substr((string)($doc['name']??''),0,60)];
  if($kind==='del') $d['doc']=$doc;
  doc_put($pdo,'arch',$aid,array_merge($d,$extra));
}
function arch_del($pdo,$col,$id,$bid){
  if(in_array($col,['students','subjects','teachers','absences','depts'],true)){ $ex=doc_get($pdo,$col,$id); if($ex) arch_put($pdo,$bid,$col,$id,$ex); }
  $pdo->prepare('DELETE FROM docs WHERE col=? AND id=?')->execute([$col,$id]);
}
function arch_purge($pdo,$force=false){
  $st=doc_get($pdo,'meta','archp')?:[]; if(!$force&&time()-(int)($st['t']??0)<3600) return 0;
  doc_put($pdo,'meta','archp',['t'=>time()]);
  $lim=time()-30*86400; $n=0; $del=$pdo->prepare('DELETE FROM docs WHERE col=? AND id=?');
  foreach($pdo->query("SELECT id,data FROM docs WHERE col='arch'")->fetchAll(PDO::FETCH_ASSOC) as $r){
    $d=json_decode($r['data'],true); if(is_array($d)&&(int)($d['at']??0)<$lim){ $del->execute(['arch',$r['id']]); $n++; }
  }
  return $n;
}
