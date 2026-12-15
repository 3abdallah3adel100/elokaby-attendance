import {createServer} from 'node:http';
import {createHash,randomBytes,scryptSync,timingSafeEqual} from 'node:crypto';
import {readFileSync,existsSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {openDB} from './db.mjs';
import {TYPES,STATUS,cairoNow,validDate,minuteOf,daysBetween,latePenalty,absencePenalty,deduction,timelyPermission,weekday,noticeLabel} from './policy.mjs';

process.umask(0o077);
const origin=new URL(process.env.APP_ORIGIN||'http://localhost:3000').origin;
const config={origin};
if(process.env.NODE_ENV==='production'&&(!origin.startsWith('https:')||!process.env.DATA_DIR||!isAbsolute(process.env.DATA_DIR))) throw new Error('Production requires an HTTPS APP_ORIGIN and persistent DATA_DIR');
const db=openDB(process.env.DATA_DIR||'data');
const gmailFile=new URL('./gmail.mjs',import.meta.url);
const gmail=existsSync(gmailFile)?await import(gmailFile.href):null;
const css=readFileSync(new URL('./style.css',import.meta.url));
const random=()=>randomBytes(32).toString('hex');
const sha=s=>createHash('sha256').update(s).digest('hex');
const iso=()=>new Date().toISOString();
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function equal(a,b){return typeof a==='string'&&typeof b==='string'&&Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));}
const hashPassword=p=>{const salt=random();return salt+':'+scryptSync(p,salt,64).toString('hex');};
const verify=(p,h)=>{let [salt,digest]=(h||fallbackHash).split(':');return equal(scryptSync(p,salt,64).toString('hex'),digest);};
const fallbackHash=hashPassword(random());
const clean=(s,n=120)=>typeof s==='string'?s.trim().slice(0,n):'';
const emailValid=s=>s.length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
const integer=(s,min,max)=>/^\d+$/.test(s??'')&&Number(s)>=min&&Number(s)<=max?Number(s):null;
const number=(s,min,max)=>/^\d+(\.\d{1,2})?$/.test(s??'')&&Number(s)>=min&&Number(s)<=max?Number(s):null;
function audit(uid,event,target){db.prepare('INSERT INTO audit(user_id,event,target,at) VALUES(?,?,?,?)').run(uid,event,String(target),iso());}
function getSettings(user){
 const map=Object.fromEntries(db.prepare('SELECT key,value FROM settings').all().map(r=>[r.key,r.value]));
 return {shiftStart:user?.shift_start||map.shiftStart,workMinutes:user?.work_minutes??Number(map.workMinutes),grace:Number(map.grace),multiplier:Number(map.multiplier),divisor:user?.divisor??Number(map.dailyDivisor),annualDays:user?.annual_days??(map.annualDays===''?null:Number(map.annualDays)),remoteDays:user?.remote_days??(map.remoteDays===''?null:Number(map.remoteDays))};
}
if(process.argv.includes('--setup-admin')){
 const name=clean(process.env.ADMIN_NAME),email=clean(process.env.ADMIN_EMAIL,254).toLowerCase(),p=process.env.ADMIN_PASSWORD||'';
 if(!name||!emailValid(email)||p.length<12||p.length>128) throw new Error('Set ADMIN_NAME, ADMIN_EMAIL and a 12–128 character ADMIN_PASSWORD');
 if(db.prepare('SELECT 1 FROM users WHERE role=\'admin\' LIMIT 1').get()) throw new Error('An administrator already exists');
 const r=db.prepare("INSERT INTO users(email,name,password_hash,role,department,branch,fingerprint) VALUES(?,?,?,'admin',?,?,?)").run(email,name,hashPassword(p),clean(process.env.ADMIN_DEPARTMENT),clean(process.env.ADMIN_BRANCH),clean(process.env.ADMIN_FINGERPRINT));
 audit(Number(r.lastInsertRowid),'bootstrap_admin',r.lastInsertRowid);
 console.log('Administrator created');process.exit(0);
}
function cookie(res,key,value,maxAge){
 const secure=origin.startsWith('https:')?'; Secure':'';
 res.setHeader('Set-Cookie',key+'='+value+'; Path=/; HttpOnly; SameSite=Lax; Max-Age='+maxAge+secure);
}
function cookieRead(req,k){return (req.headers.cookie||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(k+'='))?.slice(k.length+1)||'';}
function current(req){
 const token=cookieRead(req,'att_session');
 return /^[a-f0-9]{64}$/.test(token)?db.prepare('SELECT u.*,s.csrf,s.token FROM sessions s JOIN users u ON u.id=s.user_id WHERE token=? AND expires>? AND active=1').get(sha(token),Date.now()):null;
}
function redirect(res,path){res.writeHead(303,{Location:path});res.end();}
const parsed=new WeakMap();
async function readForm(req){
 if(parsed.has(req))return parsed.get(req);
 const contentType=String(req.headers['content-type']||'');
 const multipart=req.method==='POST'&&new URL(req.url,origin).pathname==='/gmail/send'&&contentType.startsWith('multipart/form-data;');
 if(!multipart&&!contentType.startsWith('application/x-www-form-urlencoded'))throw Object.assign(new Error('صيغة البيانات غير صالحة'),{status:415});
 const chunks=[];let n=0;for await(const c of req){n+=c.length;if(n>(multipart?5*1024*1024:65000))throw Object.assign(new Error('حجم البيانات غير مناسب'),{status:413});chunks.push(c);}
 const bytes=Buffer.concat(chunks);
 const form=multipart?await new Response(bytes,{headers:{'content-type':contentType}}).formData():new URLSearchParams(bytes.toString('utf8'));parsed.set(req,form);return form;
}
const hidden=(k,v)=>'<input type="hidden" name="'+esc(k)+'" value="'+esc(v)+'">';
const begin=(path,csrf,inline=false)=>'<form method="post" action="'+path+'"'+(inline?' class="inline"':'')+'>'+hidden('_csrf',csrf);
const input=(label,name,type='text',value='',extra='')=>'<label>'+label+'<input name="'+name+'" type="'+type+'" value="'+esc(value)+'" '+extra+'></label>';
const btn=(label,extra='')=>'<button '+extra+'>'+label+'</button>';
const select=(label,name,values,chosen)=>'<label>'+label+'<select name="'+name+'">'+Object.entries(values).map(([id,x])=>'<option value="'+esc(id)+'" '+(String(chosen)===id?'selected':'')+'>'+esc(x)+'</option>').join('')+'</select></label>';
const fmt=new Intl.NumberFormat('ar-EG',{maximumFractionDigits:2});
const f=n=>fmt.format(n);
const dt=s=>esc(s??'—');
const admin=u=>u.role==='admin';
const reviewer=u=>['admin','hr'].includes(u.role);
const err=(message,status=400)=>{throw Object.assign(new Error(message),{status});};
function page(res,title,body,u,status=200){
 res.writeHead(status,{'Content-Type':'text/html; charset=utf-8'});
 res.end('<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+' | عقبي</title><link rel="stylesheet" href="/style.css"></head><body><header class="bar"><a href="/" class="brand"><span class="brand-icon">ع</span><span>عقبي <small>بوابة الفريق</small></span></a>'+(u?'<nav aria-label="القائمة"><a href="/">لوحتي</a><a href="/requests">الطلبات</a><a href="/settings">الإعدادات</a>'+(reviewer(u)?'<a href="/manage">الإدارة</a>':'')+begin('/logout',u.csrf,true)+btn('خروج','class="text"')+'</form></nav>':'')+'</header><main>'+body+'</main><footer>الحضور والخصومات المعروضة تقديرية، والسجل الرسمي لدى الموارد البشرية.</footer></body></html>');
}
const heading=(tag,title,sub)=>'<div class="heading"><div class="eyebrow">'+tag+'</div><h1>'+esc(title)+'</h1><p>'+sub+'</p></div>';
const stats=(k,v,desc)=>'<article class="stat"><span>'+k+'</span><strong>'+v+'</strong><small>'+desc+'</small></article>';
const empty=s=>'<p class="empty">'+s+'</p>';
const table=(fields,html)=>'<div class="table-wrap"><table><thead><tr>'+fields.map(v=>'<th>'+v+'</th>').join('')+'</tr></thead><tbody>'+html+'</tbody></table></div>';
const cells=list=>'<tr>'+list.map(v=>'<td>'+v+'</td>').join('')+'</tr>';
let loginAttempts=new Map();
const nowMonth=()=>cairoNow().day.slice(0,7);
const parseMonth=m=>/^\d{4}-(0[1-9]|1[0-2])$/.test(m??'')?m:nowMonth();
function attendanceView(res,u,url){
 const t=cairoNow(),m=parseMonth(url.searchParams.get('month')),settings=getSettings(u);
 const records=db.prepare("SELECT * FROM attendance WHERE user_id=? AND day LIKE ? ORDER BY day DESC").all(u.id,m+'%');
 const reqs=db.prepare("SELECT * FROM requests WHERE user_id=? AND status IN ('notified','approved','approved_unpaid') AND day<=? AND end_day>=?").all(u.id,m.slice(0,4)+'-12-31',m.slice(0,4)+'-01-01');
 const today=db.prepare('SELECT * FROM attendance WHERE user_id=? AND day=?').get(u.id,t.day);
 let minutes=0,absenceDays=0,unpaidDays=0,annual=0,remote=0,closure=0,weightedLateDays=0; const usage=new Map(),remoteDates=new Set(),unpaidDates=new Set();
 const lines=records.map(r=>{
  const covered=reqs.some(x=>x.day===r.day&&timelyPermission(x,r.in_at,settings)&&minuteOf(r.in_time)-minuteOf(r.shift_start)<=x.minutes);
  const pm=r.kind==='punch'?latePenalty(r.in_time,r.shift_start,r.grace,r.multiplier,covered):0;
  let pa=0;if(r.kind==='unexcused_absence'){pa=absencePenalty(r.occurrence,r.absence_decision);if(pa===null)closure++;}
  minutes+=pm;weightedLateDays+=pm/r.work_minutes;absenceDays+=pa??0;
  return cells([dt(r.day),dt(r.in_time),dt(r.out_time),r.kind==='unexcused_absence'?'غياب مؤكد'+(pa===null?' · قرار HR مطلوب':''):r.out_at?'مكتمل':'انصراف غير مسجل',pa===null?'في انتظار القرار':pa?f(pa)+' يوم':f(pm)+' دقيقة']);
 }).join('');
 for(const x of reqs){
  const ds=daysBetween(x.day,x.end_day).filter(d=>d.startsWith(m.slice(0,4)));
  if(x.status==='approved'&&['annual','sick'].includes(x.type))for(const d of ds)usage.set(d,1);
  if(x.status==='approved_unpaid')for(const d of ds.filter(d=>d.startsWith(m)))if(['annual','sick'].includes(x.type))unpaidDates.add(d);
  if(x.type==='remote'&&x.status==='approved')for(const d of ds.filter(d=>d.startsWith(m)))remoteDates.add(d);
  if(x.type==='late_login'&&(x.status==='approved'||(x.status==='notified'&&x.emergency&&x.sent_at))&&ds.length){
   const d=ds[0];usage.set(d,Math.max(usage.get(d)||0,x.minutes/settings.workMinutes));
  }
 }
 annual=[...usage.values()].reduce((a,b)=>a+b,0);remote=remoteDates.size;unpaidDays=unpaidDates.size;
 const loss=deduction({minutes:weightedLateDays*settings.workMinutes,absenceDays,unpaidDays,workMinutes:settings.workMinutes,salary:u.salary,divisor:settings.divisor});
 const working=t.weekday<5;
 const canIn=working&&!today,canOut=working&&today?.in_at&&!today.out_at;
 const workMinutesRounded=Math.round(loss.days*settings.workMinutes);
 const duration=f(Math.floor(workMinutesRounded/settings.workMinutes))+' يوم و '+f(Math.floor(workMinutesRounded%settings.workMinutes/60))+' س و '+f(workMinutesRounded%60)+' د';
 page(res,'لوحة الحضور',heading('نظرة عامة','أهلاً، '+u.name,'راجع حضورك وطلباتك وتقدير الخصومات في مكان واحد.')+
 '<section class="today"><div><span class="eyebrow">النهارده · توقيت القاهرة</span><h2>'+dt(t.day)+'</h2><p>'+(today?.kind==='unexcused_absence'?'غياب مسجل من الإدارة':today?.in_at?'حضور '+dt(today.in_time)+(today.out_at?' · انصراف '+dt(today.out_time):' · لسه مفيش انصراف'):working?'لسه مفيش تسجيل حضور':'أجازة أسبوعية')+'</p></div><div class="actions">'+(canIn?begin('/punch',u.csrf,true)+hidden('action','in')+btn('تسجيل حضور')+'</form>':'')+(canOut?begin('/punch',u.csrf,true)+hidden('action','out')+btn('تسجيل انصراف')+'</form>':'')+'</div></section>'+
 '<form class="filter" method="get" action="/">'+input('عرض شهر','month','month',m)+btn('عرض','class="secondary"')+'</form>'+
 '<div class="stats">'+stats('خصم التأخير',f(minutes)+' د','زمن الخصم بعد تطبيق اللائحة')+stats('إجمالي الخصم المتوقع',loss.amount===null?duration:f(loss.amount)+' ج.م',duration+(closure?' · فيه قرار غياب لسه معلق':'')+(loss.amount===null?' · قيمة الخصم تتطلب المرتب وأساس الحساب':''))+stats('السنوي والمرضي',f(annual)+' يوم','المستخدم في '+esc(m.slice(0,4))+(settings.annualDays===null?' · الرصيد مش متظبط':' · متبقي '+f(settings.annualDays-annual)))+stats('ريموت الشهر',f(remote)+' يوم',settings.remoteDays===null?'السقف الشهري مش متظبط':'متبقي '+f(settings.remoteDays-remote))+'</div>'+
 '<section class="panel"><h2>سجل الشهر</h2>'+(lines?table(['التاريخ','حضور','انصراف','الحالة','الخصم'],lines):empty('مفيش تسجيلات في الشهر ده.'))+'</section>',u);
}
function requestView(res,u,url){
 const rows=db.prepare('SELECT * FROM requests WHERE user_id=? ORDER BY day DESC,id DESC LIMIT 300').all(u.id);
 const message=url.searchParams.get('message');
 const lines=rows.map(r=>cells([esc(TYPES[r.type]),dt(r.day)+(r.end_day!==r.day?' → '+dt(r.end_day):''),r.minutes?f(r.minutes)+' د':'—','<span class="badge">'+esc(STATUS[r.status])+'</span>'+ (noticeLabel(r,getSettings(u).shiftStart)?'<small class="request-notice">'+esc(noticeLabel(r,getSettings(u).shiftStart))+'</small>':''),(gmail?.handleGmail?'<a class="control" href="/gmail/request?id='+r.id+'">الإيميل</a> ':'')+(r.status==='draft'?begin('/requests/notified',u.csrf,true)+hidden('id',r.id)+btn('بلغت من بره التطبيق','class="text"')+'</form> ':'')+(['draft','notified'].includes(r.status)?begin('/requests/cancel',u.csrf,true)+hidden('id',r.id)+btn('إلغاء','class="text danger"')+'</form>':'')])).join('');
 page(res,'الطلبات',heading('المتابعة','الطلبات والأذونات','حالة الطلب منفصلة عن مجرد إرسال الإيميل.')+(message?'<p class="notice">'+esc(message)+'</p>':'')+
 '<section class="panel"><h2>طلب جديد</h2>'+begin('/requests',u.csrf)+'<div class="form-grid">'+select('نوع الطلب','type',TYPES)+input('من يوم','day','date',cairoNow().day,'required')+input('لحد يوم (اختياري)','end_day','date')+input('مدة الإذن بالدقايق فقط','minutes','number','','min="1" max="720"')+'<label>حالة الطلب<select name="emergency"><option value="0">عادي</option><option value="1">طارئ</option></select></label></div><label>ملاحظة مختصرة (اختياري)<textarea name="reason" maxlength="500" rows="3" placeholder="بلاش بيانات طبية حساسة"></textarea></label><p class="muted">للأجازة المرضية، قدّم المستند المطلوب لقناة HR المعتمدة. الطلب العادي يتبعت قبلها بـ٤٨ ساعة على الأقل، والطارئ يتبلغ فورًا.</p>'+btn('حفظ مسودة')+'</form></section>'+
 '<section class="panel"><div class="section-title"><h2>طلباتي</h2>'+(gmail?.handleGmail?'<a class="control" href="/gmail/connect">ربط Gmail</a>':'')+'</div>'+(lines?table(['النوع','التاريخ','المدة','الحالة','إجراء'],lines):empty('مفيش طلبات لحد دلوقتي.'))+'</section>',u);
}
function settingsView(res,u,changed=false){
 page(res,'إعداداتي',heading('حسابك','الإعدادات الشخصية','رقم المرتب اختياري والإدارة ما بتشوفهوش من لوحة الإدارة.')+(changed?'<p class="notice">تم الحفظ.</p>':'')+
 '<section class="panel"><h2>تقدير الخصم</h2>'+begin('/settings',u.csrf)+'<div class="form-grid">'+input('المرتب الأساسي الشهري (جنيه)','salary','number',u.salary??'','step="0.01" min="0" max="10000000"')+input('أيام حساب المرتب (اختياري)','divisor','number',u.divisor??'','min="1" max="31"')+'</div><p class="muted">لو المرتب مش مكتوب، هتشوف الخصم بالأيام والساعات والدقايق بس. ما تحطش أساس حساب إلا لما تعرف الرقم المعتمد عندكم.</p>'+btn('حفظ الإعدادات')+'</form></section><section class="panel"><h2>كلمة السر</h2><a class="control" href="/password">تغيير كلمة السر</a></section>',u);
}
function manageView(res,u,url){
 const people=db.prepare('SELECT id,email,name,role,active,department,branch,fingerprint,shift_start,work_minutes,annual_days,remote_days FROM users ORDER BY active DESC,name').all();
 const pending=db.prepare("SELECT r.id,r.type,r.day,r.end_day,r.minutes,r.status,u.name FROM requests r JOIN users u ON u.id=r.user_id WHERE r.status='notified' ORDER BY r.day,r.id LIMIT 300").all();
 const peopleOptions=Object.fromEntries(people.filter(p=>p.active).map(p=>[p.id,p.name]));
 const log=db.prepare('SELECT a.event,a.target,a.at,u.name FROM audit a LEFT JOIN users u ON a.user_id=u.id ORDER BY a.id DESC LIMIT 50').all();
 const s=getSettings();
 const m=parseMonth(url.searchParams.get('month'));
 const team=db.prepare("SELECT a.day,a.kind,a.in_time,a.out_time,a.occurrence,a.absence_decision,u.name FROM attendance a JOIN users u ON u.id=a.user_id WHERE a.day LIKE ? ORDER BY a.day DESC,u.name LIMIT 500").all(m+'%');
 page(res,'إدارة الفريق',heading('صلاحيات الإدارة','إدارة الفريق','حسابات الموظفين، قواعد الشيفت، والقرارات اللي اتسجلت.')+
 (admin(u)?'<section class="panel"><h2>إضافة حساب</h2>'+begin('/manage/users',u.csrf)+'<div class="form-grid">'+input('الاسم','name','text','','required maxlength="120"')+input('الإيميل','email','email','','required maxlength="254"')+input('كلمة سر مؤقتة','password','password','','required minlength="12" maxlength="128" autocomplete="new-password"')+select('الصلاحية','role',{employee:'موظف',hr:'موارد بشرية'})+input('الفرع','branch','text','','required')+input('القسم','department','text','','required')+input('رقم البصمة التعريفي (مش بيانات بصمة)','fingerprint','text','','required')+'</div>'+btn('إضافة الحساب')+'</form></section><section class="panel"><h2>الحسابات والشيفتات</h2>'+table(['الاسم','الإيميل','الصلاحية','الحالة','الإعدادات'],people.map(p=>cells([esc(p.name),esc(p.email),esc({admin:'مدير',employee:'موظف',hr:'موارد بشرية'}[p.role]),p.active?'مفعّل':'موقوف','<a class="control" href="/manage/user?id='+p.id+'">تعديل</a>'])).join(''))+'</section>'+
 '<section class="panel"><h2>قواعد افتراضية</h2>'+begin('/manage/rules',u.csrf)+'<div class="form-grid">'+input('بداية الشيفت','shiftStart','time',s.shiftStart,'required')+input('مدة يوم العمل بالدقايق','workMinutes','number',s.workMinutes,'required min="60" max="720"')+input('السماح بالدقايق','grace','number',s.grace,'required min="0" max="180"')+input('معامل الخصم','multiplier','number',s.multiplier,'required min="1" max="10"')+input('أساس حساب المرتب بالأيام','dailyDivisor','number',s.divisor||'','min="1" max="31"')+input('رصيد سنوي افتراضي','annualDays','number',s.annualDays??'','min="0" max="150" step="0.01"')+input('ريموت شهري افتراضي','remoteDays','number',s.remoteDays??'','min="0" max="31"')+'</div><p class="muted">أيام العمل الأحد للخميس. سيب الحقول الاختيارية فاضية لو لسه مش معتمدة. تغييرات الشيفت لا تعيد كتابة سجلات الحضور القديمة.</p>'+btn('حفظ القواعد')+'</form></section>':'')+
 '<section class="panel"><h2>قرارات الطلبات</h2>'+(pending.length?table(['الاسم','النوع','التاريخ','القرار'],pending.map(r=>cells([esc(r.name),esc(TYPES[r.type]),esc(r.day)+(r.end_day!==r.day?' → '+esc(r.end_day):''),begin('/manage/decision',u.csrf,true)+hidden('id',r.id)+select('','status',r.type==='annual'||r.type==='sick'?{approved:'موافقة',approved_unpaid:'موافقة بدون أجر',rejected:'رفض'}:{approved:'موافقة',rejected:'رفض'})+btn('تسجيل','class="secondary"')+'</form>'])).join('')):empty('مفيش طلبات مُبلغ عنها تنتظر قرارًا.'))+'</section>'+
 '<section class="panel"><h2>تسجيل غياب مؤكد</h2><p class="muted">ده قرار إداري؛ عدم تسجيل حضور مش بيُحسب غياب تلقائي. حدّد ترتيب الغياب حسب فترة الاحتساب اللي تعتمدها HR.</p>'+begin('/manage/absence',u.csrf)+'<div class="form-grid">'+select('الموظف','user_id',peopleOptions)+input('اليوم','day','date','','required')+select('مرة الغياب','occurrence',{1:'الأولى · يوم + إنذار',2:'الثانية · ٣ أيام',3:'الثالثة أو أكثر · محتاج قرار'})+select('قرار الثالثة أو أكثر','decision',{pending:'في انتظار HR',six_days:'خصم ٦ أيام بقرار HR',disciplinary:'إجراء إداري بدون خصم محسوب هنا'})+'</div>'+btn('تسجيل الغياب')+'</form></section>'+
 '<section class="panel"><h2>حضور الفريق</h2><form class="filter" method="get" action="/manage">'+input('عرض شهر','month','month',m)+btn('عرض','class="secondary"')+'</form>'+(team.length?table(['الموظف','التاريخ','حضور','انصراف','الحالة'],team.map(r=>cells([esc(r.name),dt(r.day),dt(r.in_time),dt(r.out_time),r.kind==='unexcused_absence'?'غياب مؤكد':r.out_time?'مكتمل':'انصراف غير مسجل'])).join('')):empty('مفيش تسجيلات حضور في الشهر ده.'))+'</section>'+
 '<section class="panel"><h2>إلغاء غياب اتسجل بالغلط</h2>'+begin('/manage/undo-absence',u.csrf)+'<div class="form-grid">'+select('الموظف','user_id',peopleOptions)+input('اليوم','day','date','','required')+input('سبب التصحيح','correction','text','','required maxlength="120"')+'</div>'+btn('إلغاء الغياب','class="secondary"')+'</form></section>'+
 '<section class="panel"><h2>آخر التغييرات</h2>'+(log.length?table(['التوقيت UTC','بواسطة','الحدث','رقم السجل'],log.map(r=>cells([dt(r.at),esc(r.name),esc(r.event),esc(r.target)])).join('')):empty('السجل فاضي.'))+'</section>',u);
}
function userEdit(res,u,p){
 page(res,'تعديل الحساب',heading('الإدارة',p.name,'إعدادات الحساب والشيفت والرصيد. أرقام مرتب المستخدم لا تظهر هنا.')+
 '<section class="panel">'+begin('/manage/user',u.csrf)+hidden('id',p.id)+'<div class="form-grid">'+
 input('الاسم','name','text',p.name,'required')+input('الفرع','branch','text',p.branch,'required')+input('القسم','department','text',p.department,'required')+input('رقم البصمة التعريفي','fingerprint','text',p.fingerprint,'required')+input('بداية الشيفت (اختياري)','shift_start','time',p.shift_start??'')+input('دقايق يوم العمل (اختياري)','work_minutes','number',p.work_minutes??'','min="60" max="720"')+input('رصيد سنوي خاص (اختياري)','annual_days','number',p.annual_days??'','step="0.01" min="0" max="150"')+input('ريموت شهري خاص (اختياري)','remote_days','number',p.remote_days??'','min="0" max="31"')+(p.role==='admin'?'':select('الصلاحية','role',{employee:'موظف',hr:'موارد بشرية'},p.role)+select('الحالة','active',{1:'مفعّل',0:'موقوف'},p.active))+'</div>'+btn('حفظ')+'</form></section>'+
 (p.id===u.id?'':'<section class="panel"><h2>استرجاع الدخول</h2>'+begin('/manage/password',u.csrf)+hidden('id',p.id)+input('كلمة سر مؤقتة جديدة','password','password','','required minlength="12" maxlength="128" autocomplete="new-password"')+btn('إعادة ضبط كلمة السر')+'</form></section>'),u);
}
function passwordView(res,u){
 page(res,'تغيير كلمة السر',heading('الأمان','غيّر كلمة السر',u.must_change?'لازم تغيّر كلمة السر المؤقتة قبل تسجيل أي بيانات.':'استخدم كلمة سر جديدة لا تقل عن ١٢ حرفًا.')+'<section class="panel">'+begin('/password',u.csrf)+input('كلمة السر الحالية','current','password','','required maxlength="128" autocomplete="current-password"')+input('كلمة السر الجديدة','password','password','','required minlength="12" maxlength="128" autocomplete="new-password"')+btn('حفظ كلمة السر')+'</form></section>',u);
}
const idOf=s=>integer(s,1,Number.MAX_SAFE_INTEGER);
const mustUser=(id)=>{const p=db.prepare('SELECT id,email,name,role,active,department,branch,fingerprint,shift_start,work_minutes,annual_days,remote_days FROM users WHERE id=?').get(id);if(!p)err('الحساب مش موجود',404);return p;};
const mustRequest=(id,userId)=>{const r=userId===undefined?db.prepare('SELECT * FROM requests WHERE id=?').get(id):db.prepare('SELECT * FROM requests WHERE id=? AND user_id=?').get(id,userId);if(!r)err('الطلب مش موجود',404);return r;};
function optional(v,min,max,fn=integer){if(!v)return null;const n=fn(v,min,max);if(n===null)err('في رقم خارج النطاق المسموح');return n;}
const address=req=>req.socket.remoteAddress||'?';
function startSession(res,u){
 const token=random(),csrf=random();db.prepare('DELETE FROM sessions WHERE expires<=?').run(Date.now());
 db.prepare('INSERT INTO sessions VALUES(?,?,?,?)').run(sha(token),u.id,csrf,Date.now()+12*60*60*1000);
 cookie(res,'att_session',token,12*60*60);
}
const app=createServer(async (req,res)=>{
 let u=null;
 res.setHeader('Cache-Control','no-store'); res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');
 res.setHeader('Referrer-Policy','same-origin');
 res.setHeader('Content-Security-Policy',"default-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self' https://accounts.google.com; frame-ancestors 'none'; base-uri 'none'");
 if(origin.startsWith('https:'))res.setHeader('Strict-Transport-Security','max-age=15552000');
 try{
  const url=new URL(req.url,origin);if(url.origin!==origin)err('طلب غير صالح');
  const p=url.pathname,method=req.method;const post=method==='POST';
  if(!post&&method!=='GET')err('الطريقة غير مدعومة',405);
  if(p==='/style.css'&&!post){res.writeHead(200,{'Content-Type':'text/css; charset=utf-8'});return res.end(css);}
  if(p==='/health'&&!post){res.writeHead(200,{'Content-Type':'text/plain'});return res.end('ok');}
  if(post&&req.headers.origin!==origin)err('الطلب لازم ييجي من صفحة التطبيق نفسها',403);
  u=current(req);
  if(p==='/login'){
   if(!post){
    if(u)return redirect(res,'/');
    const nonce=random();cookie(res,'att_login',nonce,600);
    return page(res,'تسجيل الدخول',heading('بوابة فريق العقبي','تسجيل الدخول','استخدم الحساب اللي أنشأه لك مدير النظام.')+'<section class="panel auth">'+begin('/login',nonce)+input('الإيميل','email','email','','required autocomplete="username"')+input('كلمة السر','password','password','','required maxlength="128" autocomplete="current-password"')+btn('دخول')+'</form></section>',null);
   }
   const a=address(req),ts=Date.now();
   if(loginAttempts.size>1000)loginAttempts=new Map([...loginAttempts].filter(([,x])=>x.reset>ts));
   let bucket=loginAttempts.get(a);if(!bucket||bucket.reset<=ts)bucket={n:0,reset:ts+10*60*1000};
   if(bucket.n>=20)err('محاولات دخول كتير. جرّب تاني بعد شوية.',429);
   const form=await readForm(req), nonce=cookieRead(req,'att_login');
   if(!nonce||!equal(form.get('_csrf'),nonce))err('صفحة الدخول انتهت. افتحها تاني.',403);
   const email=clean(form.get('email'),254).toLowerCase(),pass=form.get('password')||'';
   const person=db.prepare('SELECT id,password_hash,active FROM users WHERE email=?').get(email);
   const ok=pass.length<=128&&verify(pass,person?.password_hash)&&person?.active;
   if(!ok){bucket.n++;loginAttempts.set(a,bucket);err('الإيميل أو كلمة السر غير صحيحين',401);}
   loginAttempts.delete(a);startSession(res,person);return redirect(res,'/');
  }
  if(!u)return redirect(res,'/login');
  const form=post?await readForm(req):null;
  if(post&&!equal(form.get('_csrf'),u.csrf))err('انتهت صلاحية النموذج. افتح الصفحة تاني.',403);
  if(p==='/logout'&&post){db.prepare('DELETE FROM sessions WHERE token=?').run(u.token);cookie(res,'att_session','',0);return redirect(res,'/login');}
  if(p==='/password'){
   if(!post)return passwordView(res,u);
   const prev=form.get('current')||'',pass=form.get('password')||'';
   if(prev.length>128||pass.length<12||pass.length>128||equal(prev,pass)||!verify(prev,u.password_hash))err('راجع كلمة السر الحالية واختار كلمة سر جديدة مختلفة من ١٢ لـ١٢٨ حرف.');
   db.prepare('UPDATE users SET password_hash=?,must_change=0 WHERE id=?').run(hashPassword(pass),u.id);
   db.prepare('DELETE FROM sessions WHERE user_id=?').run(u.id);startSession(res,u);audit(u.id,'password_changed',u.id);return redirect(res,'/');
  }
  if(u.must_change)return redirect(res,'/password');
  if(p.startsWith('/gmail/')&&gmail?.handleGmail){
   // Profile contract deliberately excludes salary, password hash, and session token.
   const {id,email,name,fingerprint,branch,department}=u;
   if(await gmail.handleGmail({req,res,url,user:{id,email,name,fingerprint,branch,department},db,redirect,readForm,config,csrf:u.csrf,esc,render:(title,body,status=200)=>page(res,title,body,u,status)}))return;
  }
  if(p==='/'&&!post)return attendanceView(res,u,url);
  if(p==='/punch'&&post){
   const time=new Date(),now=cairoNow(time),row=db.prepare('SELECT * FROM attendance WHERE user_id=? AND day=?').get(u.id,now.day);
   if(now.weekday>=5)err('النهارده مش يوم عمل حسب الجدول');
   if(form.get('action')==='in'){
    if(row)err('اليوم ده متسجل قبل كده',409);
    const s=getSettings(u);
    db.prepare('INSERT INTO attendance(user_id,day,in_at,in_time,shift_start,work_minutes,grace,multiplier) VALUES(?,?,?,?,?,?,?,?)').run(u.id,now.day,time.toISOString(),now.time,s.shiftStart,s.workMinutes,s.grace,s.multiplier);audit(u.id,'punch_in',now.day);
   }else if(form.get('action')==='out'){
    if(!row?.in_at||row.out_at)err('لازم يكون فيه حضور وانصراف مش متسجل قبل كده',409);
    db.prepare('UPDATE attendance SET out_at=?,out_time=? WHERE id=? AND out_at IS NULL').run(time.toISOString(),now.time,row.id);audit(u.id,'punch_out',now.day);
   }else err('العملية مش واضحة');
   return redirect(res,'/');
  }
  if(p==='/requests'){
   if(!post)return requestView(res,u,url);
   const type=form.get('type'),day=form.get('day'),endDay=form.get('end_day')||day;
   if(!Object.hasOwn(TYPES,type)||!validDate(day)||!validDate(endDay)||day>endDay||Date.parse(endDay)-Date.parse(day)>366*864e5||!daysBetween(day,endDay).length)err('راجع نوع الطلب وتواريخ أيام العمل');
   const minutes=['early_leave','late_login'].includes(type)?integer(form.get('minutes'),1,720):0;
   if(minutes===null||(minutes&&(day!==endDay||minutes>getSettings(u).workMinutes)))err('الإذن ليوم عمل واحد وبمدة لا تتخطى مدة الشيفت');
   const duplicate=db.prepare("SELECT 1 FROM requests WHERE user_id=? AND type=? AND day<=? AND end_day>=? AND status NOT IN ('cancelled','rejected')").get(u.id,type,endDay,day);
   if(duplicate)err('فيه طلب تاني من نفس النوع على يوم مشترك. راجعه قبل عمل طلب جديد.',409);
   const r=db.prepare('INSERT INTO requests(user_id,type,day,end_day,minutes,reason,emergency,created_at) VALUES(?,?,?,?,?,?,?,?)').run(u.id,type,day,endDay,minutes,clean(form.get('reason'),500),form.get('emergency')==='1'?1:0,iso());audit(u.id,'request_created',r.lastInsertRowid);
   return redirect(res,'/requests');
  }
  if(['/requests/cancel','/requests/notified'].includes(p)&&post){
   const row=mustRequest(idOf(form.get('id')),u.id);
   if(p.endsWith('/cancel')&&['draft','notified'].includes(row.status)){
    db.prepare("UPDATE requests SET status='cancelled',decided_at=? WHERE id=? AND user_id=?").run(iso(),row.id,u.id);audit(u.id,'request_cancelled',row.id);
   }else if(p.endsWith('/notified')&&row.status==='draft'){
    db.prepare("UPDATE requests SET status='notified',sent_at=? WHERE id=? AND user_id=?").run(iso(),row.id,u.id);audit(u.id,'notification_attested',row.id);
   }else err('الحالة الحالية للطلب لا تسمح بالإجراء ده',409);
   return redirect(res,'/requests');
  }
  if(p==='/settings'){
   if(!post)return settingsView(res,u,url.searchParams.get('saved')==='1');
   const salary=optional(form.get('salary'),0,10000000,number),divisor=optional(form.get('divisor'),1,31);
   db.prepare('UPDATE users SET salary=?,divisor=? WHERE id=?').run(salary,divisor,u.id);audit(u.id,'private_settings_changed',u.id);return redirect(res,'/settings?saved=1');
  }
  if(p==='/manage'&&!post&&reviewer(u))return manageView(res,u,url);
  if(p==='/manage/decision'&&post&&reviewer(u)){
   const r=mustRequest(idOf(form.get('id'))),next=form.get('status');
   if(r.user_id===u.id)err('مينفعش تعتمد طلبك بنفسك.',403);
   if(r.status!=='notified'||!['approved','approved_unpaid','rejected'].includes(next)||(next==='approved_unpaid'&&!['annual','sick'].includes(r.type)))err('الطلب مش في حالة تسمح بالقرار ده',409);
   if(['approved','approved_unpaid'].includes(next)&&['annual','sick','remote'].includes(r.type)&&db.prepare("SELECT 1 FROM attendance WHERE user_id=? AND day>=? AND day<=? AND kind='unexcused_absence' LIMIT 1").get(r.user_id,r.day,r.end_day))err('فيه غياب مؤكد في الفترة. الغيه الأول عشان ما يحصلش خصم مرتين.',409);
   db.prepare('UPDATE requests SET status=?,decided_at=? WHERE id=?').run(next,iso(),r.id);audit(u.id,'request_'+next,r.id);return redirect(res,'/manage');
  }
  if(p==='/manage/absence'&&post&&reviewer(u)){
   const person=mustUser(idOf(form.get('user_id'))),day=form.get('day'),occ=integer(form.get('occurrence'),1,3),decision=form.get('decision');
   if(person.id===u.id||!validDate(day)||day>cairoNow().day||weekday(day)>=5||occ===null||!['pending','six_days','disciplinary'].includes(decision))err('راجع الموظف واليوم وترتيب الغياب. مينفعش تسجل القرار لنفسك.');
   if(db.prepare("SELECT 1 FROM requests WHERE user_id=? AND day<=? AND end_day>=? AND status IN ('approved','approved_unpaid') AND type IN ('annual','sick','remote')").get(person.id,day,day))err('اليوم عليه أجازة أو ريموت موافَق عليه بالفعل',409);
   const existing=db.prepare('SELECT id,kind FROM attendance WHERE user_id=? AND day=?').get(person.id,day);
   if(existing?.kind==='punch')err('اليوم فيه حضور متسجل؛ الغياب مش هيمسحه.',409);
   const s=getSettings(person);
   if(existing)db.prepare('UPDATE attendance SET occurrence=?,absence_decision=? WHERE id=?').run(occ,occ===3?decision:null,existing.id);
   else db.prepare("INSERT INTO attendance(user_id,day,shift_start,work_minutes,grace,multiplier,kind,occurrence,absence_decision) VALUES(?,?,?,?,?,?,'unexcused_absence',?,?)").run(person.id,day,s.shiftStart,s.workMinutes,s.grace,s.multiplier,occ,occ===3?decision:null);
   audit(u.id,'absence_reviewed',person.id+':'+day);return redirect(res,'/manage');
  }
  if(p==='/manage/undo-absence'&&post&&reviewer(u)){
   const person=mustUser(idOf(form.get('user_id'))),day=form.get('day'),reason=clean(form.get('correction'));
   if(person.id===u.id||!validDate(day)||!reason)err('راجع الموظف واليوم وسبب التصحيح');
   const existing=db.prepare("SELECT id FROM attendance WHERE user_id=? AND day=? AND kind='unexcused_absence'").get(person.id,day);
   if(!existing)err('اليوم مفيهوش غياب مؤكد',404);
   db.exec('BEGIN');
   try{db.prepare('DELETE FROM attendance WHERE id=?').run(existing.id);audit(u.id,'absence_reversed',person.id+':'+day+' · '+reason);db.exec('COMMIT');}
   catch(e){db.exec('ROLLBACK');throw e;}
   return redirect(res,'/manage');
  }
  if(p==='/manage/users'&&post&&admin(u)){
   const email=clean(form.get('email'),254).toLowerCase(),name=clean(form.get('name')),role=form.get('role'),pass=form.get('password')||'',dept=clean(form.get('department')),branch=clean(form.get('branch')),fingerprint=clean(form.get('fingerprint'));
   if(!emailValid(email)||!name||!dept||!branch||!fingerprint||!['employee','hr'].includes(role)||pass.length<12||pass.length>128)err('راجع البيانات المطلوبة وكلمة السر المؤقتة');
   if(db.prepare('SELECT 1 FROM users WHERE email=?').get(email))err('الإيميل متسجل بالفعل',409);
   const r=db.prepare('INSERT INTO users(email,name,password_hash,role,must_change,department,branch,fingerprint) VALUES(?,?,?,?,1,?,?,?)').run(email,name,hashPassword(pass),role,dept,branch,fingerprint);
   audit(u.id,'user_created',r.lastInsertRowid);return redirect(res,'/manage');
  }
  if(p==='/manage/user'&&admin(u)){
   const person=mustUser(idOf(post?form.get('id'):url.searchParams.get('id')));
   if(!post)return userEdit(res,u,person);
   const name=clean(form.get('name')),dept=clean(form.get('department')),branch=clean(form.get('branch')),fingerprint=clean(form.get('fingerprint')),shift=form.get('shift_start')||null,role=person.role==='admin'?'admin':form.get('role'),active=person.role==='admin'?1:integer(form.get('active'),0,1);
   if(!name||!dept||!branch||!fingerprint||(!['employee','hr'].includes(role)&&person.role!=='admin')||active===null||(shift&&minuteOf(shift)===null))err('راجع إعدادات الحساب والشيفت');
   db.prepare('UPDATE users SET name=?,department=?,branch=?,fingerprint=?,shift_start=?,work_minutes=?,annual_days=?,remote_days=?,role=?,active=? WHERE id=?').run(name,dept,branch,fingerprint,shift,optional(form.get('work_minutes'),60,720),optional(form.get('annual_days'),0,150,number),optional(form.get('remote_days'),0,31),role,active,person.id);
   if(!active||role!==person.role)db.prepare('DELETE FROM sessions WHERE user_id=?').run(person.id);
   audit(u.id,'user_changed',person.id);return redirect(res,'/manage');
  }
  if(p==='/manage/password'&&post&&admin(u)){
   const person=mustUser(idOf(form.get('id'))),pass=form.get('password')||'';
   if(person.role==='admin'||pass.length<12||pass.length>128)err('اختار كلمة سر مؤقتة من ١٢ لـ١٢٨ حرف لحساب موظف.');
   db.prepare('UPDATE users SET password_hash=?,must_change=1 WHERE id=?').run(hashPassword(pass),person.id);
   db.prepare('DELETE FROM sessions WHERE user_id=?').run(person.id);
   audit(u.id,'password_reset',person.id);return redirect(res,'/manage');
  }
  if(p==='/manage/rules'&&post&&admin(u)){
   const shiftStart=form.get('shiftStart'),workMinutes=integer(form.get('workMinutes'),60,720),grace=integer(form.get('grace'),0,180),multiplier=integer(form.get('multiplier'),1,10);
   if(minuteOf(shiftStart)===null||workMinutes===null||grace===null||multiplier===null)err('راجع قواعد الشيفت والخصومات.');
   const rules={shiftStart,workMinutes,grace,multiplier,dailyDivisor:optional(form.get('dailyDivisor'),1,31),annualDays:optional(form.get('annualDays'),0,150,number),remoteDays:optional(form.get('remoteDays'),0,31)};
   db.exec('BEGIN');try{const put=db.prepare('UPDATE settings SET value=? WHERE key=?');for(const [k,v] of Object.entries(rules))put.run(String(v??''),k);audit(u.id,'rules_changed','defaults');db.exec('COMMIT');}catch(e){db.exec('ROLLBACK');throw e;}
   return redirect(res,'/manage');
  }
  err('الصفحة مش موجودة أو مش متاحة لحسابك.',404);
 }catch(e){
  if(res.headersSent){res.end();return;}
  const status=Number.isInteger(e.status)?e.status:500;
  if(status>=500)console.error(e.name,e.code||'APP_ERROR');
  return page(res,'تنبيه',heading('تنبيه',status>=500?'حصل خطأ غير متوقع':e.message,'ارجع للصفحة السابقة وحاول تاني.')+'<a class="control" href="/">رجوع للوحة</a>',u,status);
 }
});
app.requestTimeout=30000;
app.listen(Number(process.env.PORT||3000),process.env.BIND_HOST||'127.0.0.1',()=>console.log('Attendance portal listening'));
