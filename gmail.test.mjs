import {test} from 'node:test';
import assert from 'node:assert/strict';
import {makeMime,requestDraft,relevantReplies} from './gmail.mjs';
import {DatabaseSync} from 'node:sqlite';
import {handleGmail} from './gmail.mjs';

const user={id:1,fingerprint:'123',name:'Test User',branch:'Example',department:'Marketing'};
const request={id:42,type:'annual',day:'2026-12-25',end_day:'2026-12-26',reason:'سبب تجريبي',status:'draft'};
const recipients=['hr@example.test'];
test('draft has fixed subject, exact identity layout and request ID; encodes Arabic as UTF-8',()=>{
  const draft=requestDraft(user,request,recipients);
  assert.equal(draft.subject,'Leave Request');
  assert.ok(draft.body.startsWith('User ID Fingerprint  : 123\nName : Test User\nBranch : Example\nDepartment : Marketing'));
  assert.match(draft.body,/EO-ATT-42/);
  const mime=Buffer.from(makeMime('person@example.test',draft),'base64url').toString();
  assert.match(mime,/From: person@example.test\r\nTo: hr@example.test/);
  const body=Buffer.from(mime.split('\r\n\r\n')[1],'base64').toString();
  assert.match(body,/سبب تجريبي/);
  assert.throws(()=>makeMime('person@example.test\r\nBcc: outsider@example.test',draft));
});
const raw=(id,label,date,headers,snippet)=>({id,labelIds:[label],internalDate:date,
  payload:{headers:Object.entries(headers).map(([name,value])=>({name,value}))},snippet});
test('same-subject thread does not link unrelated replies; only recognized addresses shown',()=>{
  const result=relevantReplies([
    raw('a','SENT',10,{'Message-ID':'<42@example.test>'}),
    raw('b','INBOX',20,{'From':'HR <hr@example.test>','Message-ID':'<b@example.test>','In-Reply-To':'<42@example.test>'},'matched'),
    raw('c','INBOX',30,{'From':'HR <hr@example.test>','References':'<99@example.test>'},'another request'),
    raw('d','INBOX',40,{'From':'attacker@example.test','References':'<42@example.test>'},'untrusted'),
    raw('e','INBOX',50,{'From':'hr@example.test','In-Reply-To':'<b@example.test>'},'follow-up'),
  ],'a',recipients);
  assert.deepEqual(result.map(x=>x.snippet),['matched','follow-up']);
});
test('OAuth state is session-scoped, single-use, and does not store token values',async ()=>{
  const old=Object.fromEntries(['GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GMAIL_TOKEN_KEY'].map(k=>[k,process.env[k]]));
  Object.assign(process.env,{GOOGLE_CLIENT_ID:'fake-client',GOOGLE_CLIENT_SECRET:'fake-secret',GMAIL_TOKEN_KEY:'1'.repeat(64)});
  const db=new DatabaseSync(':memory:');
  async function hit(path,method,csrf) {
    const response={headers:{},setHeader(k,v){this.headers[k]=v},end(s){this.body=s}};
    await handleGmail({req:{method},res:response,url:new URL('https://fake.example.test'+path),user,db,config:{origin:'https://fake.example.test'},csrf});
    return response;
  }
  try {
    const begin=await hit('/gmail/connect','POST','old-session');
    assert.equal(begin.statusCode,303);
    const q=new URL(begin.headers.Location).searchParams;
    assert.equal(q.get('code_challenge_method'),'S256');
    assert.equal(db.prepare('SELECT count(*) n FROM gmail_oauth_states').get().n,1);
    assert.equal((await hit('/gmail/callback?state='+q.get('state')+'&error=access_denied','GET','other-session')).statusCode,400);
    assert.equal(db.prepare('SELECT count(*) n FROM gmail_oauth_states').get().n,1);
    assert.equal((await hit('/gmail/callback?state='+q.get('state')+'&error=access_denied','GET','old-session')).statusCode,400);
    assert.equal(db.prepare('SELECT count(*) n FROM gmail_oauth_states').get().n,0);
  } finally { db.close(); for(const [k,v] of Object.entries(old)) v===undefined?delete process.env[k]:process.env[k]=v; }
});

test('medical attachment MIME encodes the checked bytes without persisting a filename', async ()=>{
  const {checkAttachment}=await import('./gmail.mjs');
  const fixture=Buffer.from('%PDF-fake-test');
  assert.throws(()=>checkAttachment('bad.png',fixture));
  const attachment=checkAttachment('employee-private-name.pdf',fixture);
  const mime=Buffer.from(makeMime('person@example.test',requestDraft(user,request,recipients),attachment),'base64url').toString();
  assert.match(mime,/Content-Disposition: attachment; filename="request-attachment.pdf"/);
  assert.ok(mime.includes(fixture.toString('base64')));
  assert.ok(!mime.includes('employee-private-name'));
});

test('mock Google: connect, inspect, confirm delivery once, and never treat sent as approval', async t=>{
  const envs={GOOGLE_CLIENT_ID:'fake-client',GOOGLE_CLIENT_SECRET:'fake-secret',GMAIL_TOKEN_KEY:'2'.repeat(64),HR_RECIPIENTS:'hr@example.test'};
  const old=Object.fromEntries(Object.keys(envs).map(k=>[k,process.env[k]]));
  Object.assign(process.env,envs);
  const db=new DatabaseSync(':memory:');
  db.exec("CREATE TABLE requests(id INTEGER PRIMARY KEY,user_id INTEGER,type TEXT,day TEXT,end_day TEXT,reason TEXT,minutes INTEGER,emergency INTEGER,status TEXT,sent_at TEXT);");
  db.prepare("INSERT INTO requests VALUES(42,1,'annual','2026-12-20','2026-12-20','',0,0,'draft',NULL)").run();
  const scope='https://www.googleapis.com/auth/gmail.send';
  let sends=0;
  t.mock.method(globalThis,'fetch',async (url,options)=>{
    if(url==='https://oauth2.googleapis.com/token') return Response.json({
      access_token:'test-access',refresh_token:'test-refresh',scope
    });
    if(url==='https://openidconnect.googleapis.com/v1/userinfo')
      return Response.json({email:'employee@example.test',email_verified:true});
    if(url==='https://gmail.googleapis.com/gmail/v1/users/me/messages/send') {
      ++sends;
      assert.match(Buffer.from(JSON.parse(options.body).raw,'base64url').toString(),/To: hr@example.test/);
      return Response.json({id:'gmail_message',threadId:'gmail_thread'});
    }
    throw Error('Unexpected endpoint');
  });
  async function hit(path,method='GET',params={},activeUser=user) {
    const response={headers:{},setHeader(k,v){this.headers[k]=v},end(s){this.body=s}};
    const redirect=(r,loc)=>{r.statusCode=303;r.headers.Location=loc;};
    await handleGmail({req:{method},res:response,url:new URL('https://fake.example.test'+path),
      user:activeUser,db,config:{origin:'https://fake.example.test'},csrf:'fake-csrf',readForm:async()=>new URLSearchParams(params),redirect});
    return response;
  }
  try {
    const begin=await hit('/gmail/connect','POST');
    const state=new URL(begin.headers.Location).searchParams.get('state');
    assert.equal((await hit('/gmail/callback?code=example&state='+state)).statusCode,303);
    const saved=db.prepare('SELECT token FROM gmail_links WHERE user_id=1').get().token;
    assert.ok(!saved.includes('test-refresh'));
    const page=await hit('/gmail/request?id=42');
    assert.match(page.body,/تأكيد وإرسال الإيميل/);
    const sig=page.body.match(/name="sig" value="([^"]+)"/)[1];
    assert.equal((await hit('/gmail/send','POST',{id:'42',sig:'invalid'})).statusCode,409);
    assert.equal(sends,0);
    assert.equal((await hit('/gmail/send','POST',{id:'42',sig})).statusCode,303);
    assert.equal(db.prepare('SELECT status FROM requests WHERE id=42').get().status,'notified');
    assert.equal((await hit('/gmail/send','POST',{id:'42',sig})).statusCode,409);
    assert.equal(sends,1);
  } finally {db.close(); for(const [k,v] of Object.entries(old)) v===undefined?delete process.env[k]:process.env[k]=v; }
});
