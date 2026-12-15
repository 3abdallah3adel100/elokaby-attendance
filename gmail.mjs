import { randomBytes, createHash, createHmac, createCipheriv, createDecipheriv, timingSafeEqual } from 'node:crypto';

const oauth = 'https://oauth2.googleapis.com';
const api = 'https://gmail.googleapis.com/gmail/v1/users/me';
const sendScope = 'https://www.googleapis.com/auth/gmail.send';
const readScope = 'https://www.googleapis.com/auth/gmail.readonly';
const emailRE = /^[a-z0-9.!#$%&'*+\/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;
const idRE = /^[a-z0-9_-]{1,128}$/i;
const attachmentRequired = new Set(['sick']);
const maxAttachmentBytes = 4 * 1024 * 1024;
const types = {
  annual: ['Leave Request', 'Annual Leave'], sick: ['Leave Request', 'Sick Leave'],
  remote: ['Remote Work Request', 'Remote Work'], early_leave: ['Attendance Permission Request','Early Leave'],
  late_login: ['Attendance Permission Request','Late Login'],
};
const b64 = value => Buffer.from(value).toString('base64');
const digest = value => createHash('sha256').update(value).digest('base64url');
const escDefault = t => String(t ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const singleLine = t => String(t ?? '').replace(/[\r\n\u0000]/g,' ').trim();
function list(raw) {
  const entries = String(raw || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
  return [...new Set(entries)].filter(x => emailRE.test(x) && x.length <= 254);
}
function mailbox(text) {
  const value = String(text || '').trim().toLowerCase();
  const addr = value.match(/<([^<>]+)>$/)?.[1] ?? value;
  return emailRE.test(addr) ? addr : '';
}
function seal(secret, key, userId) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from('gmail-token:' + userId));
  return [iv,c.update(secret,'utf8'),c.final(),c.getAuthTag()].map(b=>b.toString('base64url')).join('.');
}
function unseal(value,key,userId) {
  const [iv, a, b, tag] = value.split('.').map(v => Buffer.from(v,'base64url'));
  const d = createDecipheriv('aes-256-gcm',key,iv);
  d.setAAD(Buffer.from('gmail-token:' + userId));
  d.setAuthTag(tag);
  return Buffer.concat([d.update(a),d.update(b),d.final()]).toString('utf8');
}
function same(a,b) {
  const x=Buffer.from(a),y=Buffer.from(b);
  return x.length===y.length && timingSafeEqual(x,y);
}
function env(origin) {
  const keyText = process.env.GMAIL_TOKEN_KEY || '';
  const key = /^[a-f0-9]{64}$/i.test(keyText) ? Buffer.from(keyText,'hex') : null;
  const client_id=process.env.GOOGLE_CLIENT_ID, client_secret=process.env.GOOGLE_CLIENT_SECRET;
  const recipients=list(process.env.HR_RECIPIENTS), responders=list(process.env.HR_APPROVER_EMAILS);
  return {key,client_id,client_secret,recipients,responders,redirect_uri: origin+'/gmail/callback',
    enabled:Boolean(key && client_id && client_secret && origin?.startsWith('https://')),
    read:process.env.ENABLE_GMAIL_READ==='true'};
}
function init(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS gmail_oauth_states(
      state TEXT PRIMARY KEY, user_id INTEGER NOT NULL, session_key TEXT NOT NULL, verifier TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS gmail_links(
      user_id INTEGER PRIMARY KEY, email TEXT NOT NULL, token TEXT NOT NULL, can_read INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS gmail_deliveries(
      request_id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, account TEXT NOT NULL, state TEXT NOT NULL,
      message_id TEXT, thread_id TEXT, updated_at TEXT NOT NULL);
  `);
}
async function json(url, options = {}) {
  const response = await fetch(url, { ...options, redirect:'error', signal:AbortSignal.timeout(15000) });
  if (!response.ok) {
    const e=new Error('Google request failed'); e.status=response.status; throw e;
  }
  return response.json();
}
function token(cfg, params) {
  return json(oauth+'/token',{ method:'POST', body:new URLSearchParams({
    client_id:cfg.client_id,client_secret:cfg.client_secret,...params
  }) });
}
async function access(cfg, link, userId) {
  const result=await token(cfg,{grant_type:'refresh_token',refresh_token:unseal(link.token,cfg.key,userId)});
  if (!result.access_token) throw new Error('No access token');
  return result.access_token;
}
function authHeader(accessToken) { return {Authorization:'Bearer '+accessToken}; }

export function requestDraft(user,row,recipients) {
  const [subject,type] = types[row.type];
  const dates = row.day === row.end_day || !row.end_day ? row.day : row.day+' to '+row.end_day;
  const lines = [
    'User ID Fingerprint  : '+singleLine(user.fingerprint),
    'Name : '+singleLine(user.name),
    'Branch : '+singleLine(user.branch),
    'Department : '+singleLine(user.department),
    '', 'Hello,',
    '', 'I would like to submit a '+type+' request.',
    'Date: '+dates,
  ];
  if (row.minutes) lines.push('Duration: '+row.minutes+' minutes');
  if (row.emergency) lines.push('Emergency request: Yes');
  if (row.reason) lines.push('', 'Notes: '+row.reason);
  lines.push('', 'Request reference: EO-ATT-'+row.id, '', 'Thank you,', singleLine(user.name));
  return {to:recipients,subject,body:lines.join('\n')};
}
function fold64(value) { return b64(value).match(/.{1,76}/g)?.join('\r\n') || ''; }
export function checkAttachment(name,bytes) {
  if (!bytes.length || bytes.length>maxAttachmentBytes) throw Error('Attachment size');
  const ext=String(name).split('.').at(-1).toLowerCase();
  const match=ext==='pdf' && bytes.subarray(0,5).equals(Buffer.from('%PDF-')) ? ['pdf','application/pdf'] :
    ext==='png' && bytes.subarray(0,8).equals(Buffer.from('89504e470d0a1a0a','hex')) ? ['png','image/png'] :
    ['jpg','jpeg'].includes(ext) && bytes.subarray(0,3).equals(Buffer.from('ffd8ff','hex')) ? ['jpg','image/jpeg'] : null;
  if (!match) throw Error('Attachment type');
  return {name:'request-attachment.'+match[0],mime:match[1],bytes};
}

export function makeMime(from, draft, attachment) {
  if (!emailRE.test(from) || !draft.to.every(x=>emailRE.test(x)) || !draft.to.length) throw Error('Invalid address');
  const headers=['From: '+from,'To: '+draft.to.join(', '),'Subject: '+singleLine(draft.subject),'MIME-Version: 1.0'];
  const part=['Content-Type: text/plain; charset=UTF-8','Content-Transfer-Encoding: base64','',fold64(draft.body)];
  if (!attachment) return Buffer.from([...headers,...part].join('\r\n')).toString('base64url');
  const boundary='att_'+randomBytes(18).toString('hex');
  return Buffer.from([...headers,'Content-Type: multipart/mixed; boundary="'+boundary+'"','',
    '--'+boundary,...part,'--'+boundary,
    'Content-Type: '+attachment.mime,
    'Content-Disposition: attachment; filename="'+attachment.name+'"',
    'Content-Transfer-Encoding: base64','',fold64(attachment.bytes),'--'+boundary+'--',''
  ].join('\r\n')).toString('base64url');
}

export function relevantReplies(messages,sentId,responders) {
  const header=(m,name)=>String(m.payload?.headers?.find(h=>h.name.toLowerCase()===name)?.value||'');
  const references=(m,name)=>header(m,name).match(/<[^<>\s]+>/g)||[];
  const original = messages.find(m=>m.id===sentId && m.labelIds?.includes('SENT'));
  if (!original || !Number.isFinite(Number(original.internalDate))) return [];
  const matched=new Set(references(original,'message-id'));
  if (!matched.size) return [];
  const replies=[];
  for (const m of messages.toSorted((a,b)=>Number(a.internalDate)-Number(b.internalDate))) {
    if (m.id===sentId || !(Number(m.internalDate)>Number(original.internalDate))) continue;
    if (![...references(m,'in-reply-to'),...references(m,'references')].some(x=>matched.has(x))) continue;
    const from=mailbox(header(m,'from'));
    if (!from || m.labelIds?.includes('SENT') || !responders.includes(from)) continue;
    for (const ref of references(m,'message-id')) matched.add(ref);
    replies.push({from,timestamp:Number(m.internalDate),snippet:String(m.snippet||'').slice(0,500)});
  }
  return replies.slice(-10);
}

export async function handleGmail({req,res,url,user,db,redirect,readForm,config,esc=escDefault,csrf='',render}) {
  if (!url.pathname.startsWith('/gmail/')) return false;
  init(db);
  const cfg=env(config.origin);
  const getLink=()=>db.prepare('SELECT * FROM gmail_links WHERE user_id=?').get(user.id);
  const link=getLink();
  const $ = esc;
  const hidden=(k,v)=>'<input type="hidden" name="'+$(k)+'" value="'+$(v)+'">';
  const form=(route, content)=>'<form method="post" '+(route==='send'?'enctype="multipart/form-data" ':'')+'action="/gmail/'+route+'">'+hidden('_csrf',csrf)+content+'</form>';
  const button=t=>'<button type="submit">'+$(t)+'</button>';
  const page=(title,html,status=200)=>{
    res.statusCode=status;
    res.setHeader('Content-Type','text/html; charset=utf-8');
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Referrer-Policy','same-origin');
    const back='<p><a href="/requests">الرجوع للطلبات</a></p>';
    if(render) {render(title,'<section class="panel"><h1>'+$(title)+'</h1>'+html+back+'</section>',status);return true;}
    res.end('<!doctype html><html lang="ar" dir="rtl"><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><link rel=stylesheet href="/style.css"><title>'+$(title)+'</title><main class="wrap"><h1>'+$(title)+'</h1>'+html+back+'</main></html>');
    return true;
  };
  try {
    if (url.pathname==='/gmail/disconnect' && req.method==='POST') {
      db.prepare('DELETE FROM gmail_oauth_states WHERE user_id=?').run(user.id);
      db.prepare('DELETE FROM gmail_links WHERE user_id=?').run(user.id);
      return page('تم فصل الحساب','<p>حُذف مفتاح الوصول من النظام. لو عايز تلغي الإذن عند جوجل كمان، افتح إعدادات حساب Google.</p>');
    }
    if (!cfg.enabled) return page('ربط Gmail','<p>محتاج إعداد Google OAuth ومفتاح التشفير وHTTPS على الاستضافة. مفيش إيميلات هتتبعت قبل التفعيل.</p>',503);
    if (url.pathname==='/gmail/connect' && req.method==='GET') {
      return page('ربط Gmail', (link?'<p>الحساب الحالي: <b dir=ltr>'+$(link.email)+'</b></p>'+form('disconnect',button('فصل الحساب')):'')+
        '<p>التطبيق بيطلب إذن الإرسال'+(cfg.read?' وقراءة ردود الطلبات اللي اتبعتت من هنا فقط. جوجل بتعرض إذن قراءة عام، والتطبيق بيقصر الاستخدام على محادثة الطلب.':'.')+'</p>'+
        form('connect',button('متابعة إلى Google')));
    }
    if (url.pathname==='/gmail/connect' && req.method==='POST') {
      const verifier=randomBytes(32).toString('base64url'), state=randomBytes(32).toString('base64url');
      db.prepare('DELETE FROM gmail_oauth_states WHERE expires < ? OR user_id=?').run(Date.now(),user.id);
      db.prepare('INSERT INTO gmail_oauth_states VALUES(?,?,?,?,?)').run(digest(state),user.id,digest(csrf),verifier,Date.now()+600000);
      const q=new URLSearchParams({client_id:cfg.client_id,redirect_uri:cfg.redirect_uri,response_type:'code',
        scope:['openid','email',sendScope,...(cfg.read?[readScope]:[])].join(' '),access_type:'offline',
        prompt:'consent select_account',state,code_challenge:digest(verifier),code_challenge_method:'S256'});
      res.statusCode=303;res.setHeader('Location','https://accounts.google.com/o/oauth2/v2/auth?'+q);res.end();return true;
    }
    if (url.pathname==='/gmail/callback' && req.method==='GET') {
      const state=url.searchParams.get('state') || '';
      const pending=db.prepare('DELETE FROM gmail_oauth_states WHERE state=? AND user_id=? AND session_key=? RETURNING *')
        .get(digest(state),user.id,digest(csrf));
      if (!pending || pending.expires<Date.now() || !url.searchParams.get('code') || url.searchParams.has('error'))
        return page('الربط لم يكتمل','<p>ابدأ الربط من جديد من حسابك.</p>',400);
      const result=await token(cfg,{grant_type:'authorization_code',code:url.searchParams.get('code'),
        code_verifier:pending.verifier,redirect_uri:cfg.redirect_uri});
      if (!result.refresh_token || !String(result.scope).split(/ +/).includes(sendScope)) {
        return page('الربط لم يكتمل','<p>الإذن المطلوب للإرسال لم يتفعّل. ابدأ الربط من جديد.</p>',400);
      }
      const profile=await json('https://openidconnect.googleapis.com/v1/userinfo',{headers:authHeader(result.access_token)});
      if (profile.email_verified!==true || !emailRE.test(profile.email || '')) return page('حساب غير مؤكد','<p>اختار بريد Google موثّق.</p>',400);
      db.prepare('INSERT INTO gmail_links VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET email=excluded.email,token=excluded.token,can_read=excluded.can_read')
        .run(user.id,profile.email.toLowerCase(),seal(result.refresh_token,cfg.key,user.id),
          cfg.read && String(result.scope).split(/ +/).includes(readScope)?1:0);
      redirect(res,'/gmail/connect');return true;
    }

    const action=url.pathname;
    if (!(action==='/gmail/request' && req.method==='GET') &&
        !(['/gmail/send','/gmail/sync'].includes(action) && req.method==='POST'))
      return page('الصفحة غير موجودة','',404);
    if (!link) return page('اربط Gmail الأول','<p><a href="/gmail/connect">ربط Gmail</a></p>',409);
    const fields=req.method==='POST'?await readForm(req):url.searchParams;
    const id=fields.get('id')||'';
    if (!/^[1-9][0-9]{0,11}$/.test(id)) return page('الطلب مش موجود','',404);
    const row=db.prepare('SELECT * FROM requests WHERE id=? AND user_id=?').get(Number(id),user.id);
    if (!row||!types[row.type]) return page('الطلب مش موجود','',404);
    const delivery=()=>db.prepare('SELECT * FROM gmail_deliveries WHERE request_id=? AND user_id=?').get(row.id,user.id);
    const draft=requestDraft(user,row,cfg.recipients);
    const sig=createHmac('sha256',cfg.key).update(JSON.stringify([user.id,row.id,link.email,draft])).digest('base64url');
    const requiredAttachment=attachmentRequired.has(row.type);
    if (action==='/gmail/request') {
      const d=delivery();
      let controls='';
      if (d?.state==='sent') {
        if (d.account===link.email && cfg.read && link.can_read && cfg.responders.length)
          controls=form('sync',hidden('id',id)+button('عرض الردود اللي وصلت'));
        controls='<p>البريد اتبعت. الإرسال مش موافقة.</p>'+controls;
      } else if (d?.state==='pending') {
        controls='<p>نتيجة الإرسال غير مؤكدة. راجع Sent في Gmail باستخدام رقم الطلب. الإرسال التاني مقفول عشان نتفادى التكرار.</p>';
      } else if (row.status!=='draft') controls='<p>الطلب مش في حالة مسودة.</p>';
      else if (!cfg.recipients.length) controls='<p>المستلمين لسه مش متظبطين في إعدادات الاستضافة.</p>';
      else controls=form('send',hidden('id',id)+hidden('sig',sig)+
        '<p><label>مرفق PDF أو صورة (حد أقصى 4 MiB)'+(requiredAttachment?'، مطلوب للطلب المرضي':'، اختياري')+
        '<br><input type="file" name="attachment" accept=".pdf,.png,.jpg,.jpeg" '+(requiredAttachment?'required':'')+'></label></p>'+
        '<p>المرفق بيتبعت للمستلمين اللي فوق ومش بيتحفظ في التطبيق.</p>'+button('تأكيد وإرسال الإيميل'));

      return page('معاينة الإيميل','<p>من: <b dir=ltr>'+$(link.email)+'</b><br>إلى: <span dir=ltr>'+$(draft.to.join(', '))+
        '</span><br>العنوان: <span dir=ltr>'+$(draft.subject)+'</span></p><pre dir="ltr" class="mail-body">'+$(draft.body)+'</pre>'+controls);
    }
    if (action==='/gmail/send') {
      if (row.status!=='draft' || !cfg.recipients.length || !same(fields.get('sig')||'',sig))
        return page('الإرسال لم يتم','<p>راجع المسودة من جديد قبل الإرسال.</p>',409);
      if (delivery()) return page('الطلب اتعالج قبل كده','<p>افتح صفحة الطلب عشان تشوف الحالة.</p>',409);
      const input=fields.get('attachment');
      let attachment;
      if (input && typeof input !== 'string' && input.size>0) {
        if (input.size>maxAttachmentBytes) return page('المرفق كبير','<p>الحد الأقصى 4 MiB.</p>',400);
        try { attachment=checkAttachment(input.name,Buffer.from(await input.arrayBuffer())); }
        catch { return page('نوع المرفق غير مدعوم','<p>ارفع PDF أو PNG أو JPG صالح.</p>',400); }
      }
      if (requiredAttachment && !attachment) return page('التقرير مطلوب','<p>ارفق التقرير الطبي قبل الإرسال.</p>',400);
      const auth=await access(cfg,link,user.id);
      const current=db.prepare('SELECT status FROM requests WHERE id=? AND user_id=?').get(row.id,user.id);
      if (current?.status!=='draft' || getLink()?.token!==link.token) return page('الطلب اتغيّر','<p>راجع الحالة قبل الإرسال.</p>',409);
      const now=new Date().toISOString();
      const claimed=db.prepare('INSERT OR IGNORE INTO gmail_deliveries VALUES(?,?,?,\'pending\',NULL,NULL,?)')
        .run(row.id,user.id,link.email,now);
      if (!claimed.changes) return page('الإرسال اتطلب بالفعل','',409);
      const receipt=await json(api+'/messages/send',{method:'POST',headers:{...authHeader(auth),'Content-Type':'application/json'},
        body:JSON.stringify({raw:makeMime(link.email,draft,attachment)})});
      if (!idRE.test(receipt.id) || !idRE.test(receipt.threadId)) throw new Error('Missing Gmail receipt');
      db.exec('BEGIN');
      try {
        db.prepare("UPDATE gmail_deliveries SET state='sent',message_id=?,thread_id=?,updated_at=? WHERE request_id=? AND user_id=?")
          .run(receipt.id,receipt.threadId,new Date().toISOString(),row.id,user.id);
        db.prepare("UPDATE requests SET status='notified',sent_at=? WHERE id=? AND user_id=? AND status='draft'")
          .run(now,row.id,user.id);
        db.exec('COMMIT');
      } catch(e) {db.exec('ROLLBACK');throw e;}
      redirect(res,'/gmail/request?id='+id);return true;
    }
    const d=delivery();
    if (!cfg.read || !link.can_read || !cfg.responders.length || d?.state!=='sent' ||
        d.account!==link.email || !idRE.test(d.thread_id))
      return page('متابعة الردود غير متاحة','<p>لازم نفس حساب الإرسال وإذن القراءة وقائمة إيميلات HR المعتمدة.</p>',409);
    const auth=await access(cfg,link,user.id);
    const thread=await json(api+'/threads/'+d.thread_id+'?format=full&fields=messages(id,internalDate,labelIds,snippet,payload(headers))',
      {headers:authHeader(auth)});
    const replies=relevantReplies(thread.messages||[],d.message_id,cfg.responders);
    const rows=replies.map(x=>'<li><b dir=ltr>'+$(x.from)+'</b><br>'+$(x.snippet)+'</li>').join('');
    return page('ردود على الطلب','<p>دي مقتطفات من الردود في نفس محادثة Gmail. مش بنغيّر حالة الطلب من كلمة «تمام» أو من أي رد من غير مراجعة HR.</p>'+
      (rows?'<ul>'+rows+'</ul>':'<p>مفيش رد واضح من العناوين المعتمدة لحد دلوقتي.</p>')+
      '<p><a rel="noreferrer" href="https://mail.google.com/mail/u/?authuser='+encodeURIComponent(link.email)+'#all/'+$(d.thread_id)+'">فتح المحادثة في Gmail</a></p>');
  } catch {
    return page('تعذّر الاتصال بـ Gmail','<p>راجع الربط أو صفحة الطلب. لو كنت ضغطت إرسال، راجع Sent قبل أي محاولة جديدة.</p>',502);
  }
}
