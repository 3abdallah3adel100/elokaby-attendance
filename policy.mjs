export const TYPES = {annual:'أجازة سنوية',sick:'أجازة مرضية',remote:'عمل عن بُعد',early_leave:'انصراف مبكر',late_login:'إذن تأخير'};
export const STATUS = {draft:'مسودة',notified:'تم الإبلاغ · في انتظار القرار',approved:'موافقة HR',approved_unpaid:'موافقة HR بدون أجر',rejected:'مرفوض',cancelled:'ملغي'};
const weekdays = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
const cairo = new Intl.DateTimeFormat('en-GB',{timeZone:'Africa/Cairo',year:'numeric',month:'2-digit',day:'2-digit',weekday:'short',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
export const validDate = s => /^\d{4}-\d{2}-\d{2}$/.test(s??'') && !Number.isNaN(Date.parse(s)) && new Date(s).toISOString().slice(0,10)===s;
export const minuteOf = s => /^([01]\d|2[0-3]):[0-5]\d$/.test(s??'') ? Number(s.slice(0,2))*60+Number(s.slice(3)) : null;
export function cairoNow(d=new Date()){
  const p=Object.fromEntries(cairo.formatToParts(d).map(({type,value})=>[type,value]));
  return {day:p.year+'-'+p.month+'-'+p.day,time:p.hour+':'+p.minute,weekday:weekdays.indexOf(p.weekday)};
}
export const weekday = d => new Date(d+'T12:00:00Z').getUTCDay();
export function daysBetween(from,to,workdays=[0,1,2,3,4]){
  if(!validDate(from)||!validDate(to)||from>to) return [];
  const start=Date.parse(from), end=Date.parse(to); if(end-start>366*864e5) throw new Error('مدة الطلب طويلة');
  const dates=[];
  for(let t=start;t<=end;t+=864e5){const d=new Date(t);if(workdays.includes(d.getUTCDay())) dates.push(d.toISOString().slice(0,10));}return dates;
}
export function latePenalty(arrive,start='09:00',grace=30,multiplier=3,covered=false){
  const a=minuteOf(arrive),s=minuteOf(start);
  if(a===null||s===null||covered) return 0;
  const late=a-s; return late>grace ? late*multiplier : 0;
}
export const absencePenalty=(occurrence,thirdDecision)=>occurrence===1?1:occurrence===2?3:thirdDecision==='six_days'?6:thirdDecision==='disciplinary'?0:null;
export function deduction({minutes,absenceDays,unpaidDays,workMinutes,salary,divisor}){
  const days=absenceDays+unpaidDays+minutes/workMinutes;
  return {days,amount:salary!==null&&salary!==undefined&&divisor>0?Math.round(days*salary/divisor*100)/100:null};
}
export const isApproved = r => r.status==='approved'||r.status==='approved_unpaid';
export const timelyPermission = (r, arrival, settings) => ['notified','approved'].includes(r.status) && r.type==='late_login' && (r.emergency||r.status==='approved') && r.sent_at && Date.parse(r.sent_at)<=Date.parse(arrival) && r.minutes>0;

export function noticeDeadline(day,shift='09:00'){
 const minute=minuteOf(shift);
 if(!validDate(day)||minute===null)return null;
 const base=Date.parse(day+'T'+shift+':00Z');
 for (let delta=-5;delta<=0;delta++){
   const dt=base+delta*3600000,{day:localDay,time}=cairoNow(new Date(dt));
   if(day===localDay&&shift===time)return dt-48*3600000;
 }
 return null;
}
export function noticeLabel(r,shift){
 if(!['annual','sick'].includes(r.type))return '';
 if(r.emergency)return 'طارئ · إبلاغ فوري';
 const cutoff=noticeDeadline(r.day,shift);
 if(cutoff===null)return 'راجع موعد الإبلاغ';
 if(!r.sent_at)return Date.now()>cutoff?'فات حد الـ٤٨ ساعة':'محتاج إبلاغ قبل ٤٨ ساعة';
 return Date.parse(r.sent_at)>cutoff?'اتبلغ بعد مهلة الـ٤٨ ساعة':'اتبلغ قبلها بـ٤٨ ساعة على الأقل';
}
