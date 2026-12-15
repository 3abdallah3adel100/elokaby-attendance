import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {once} from 'node:events';
import {spawn,spawnSync} from 'node:child_process';
import {createServer} from 'node:net';
import {cairoNow,daysBetween} from './policy.mjs';

test('HTTP pilot: logins, enforced password change, punches, CSRF, requests, and salary isolation',async t=>{
 const data=mkdtempSync(join(tmpdir(),'attendance-app-test-'));
 const probe=createServer();probe.listen(0,'127.0.0.1');await once(probe,'listening');const port=probe.address().port;await new Promise(r=>probe.close(r));
 const base='http://127.0.0.1:'+port;
 const cwd=new URL('.',import.meta.url);
 const env={...process.env,NODE_ENV:'test',APP_ORIGIN:base,PORT:String(port),BIND_HOST:'127.0.0.1',DATA_DIR:data,ADMIN_NAME:'Demo Admin',ADMIN_EMAIL:'admin@example.test',ADMIN_PASSWORD:'admin-demo-test-2026'};
 const setup=spawnSync(process.execPath,['server.mjs','--setup-admin'],{cwd,env,encoding:'utf8'});
 assert.equal(setup.status,0,setup.stderr);
 const child=spawn(process.execPath,['server.mjs'],{cwd,env,stdio:['ignore','pipe','pipe']});
 t.after(async()=>{if(child.exitCode===null){child.kill();await once(child,'exit');}rmSync(data,{force:true,recursive:true});});
 await Promise.race([once(child.stdout,'data'),once(child,'exit').then(()=>{throw new Error('server exited');})]);
 function client(){
  const jar={};
  return async(path,fields,override={})=>{
   const h={Cookie:Object.entries(jar).map(([k,v])=>k+'='+v).join('; ')};
   if(fields)Object.assign(h,{'Content-Type':'application/x-www-form-urlencoded',Origin:base});
   Object.assign(h,override);
   const r=await fetch(base+path,{method:fields?'POST':'GET',body:fields?new URLSearchParams(fields):undefined,headers:h,redirect:'manual'});
   for(const raw of r.headers.getSetCookie()){const [key,val]=raw.split(';')[0].split('=');jar[key]=val;}
   return {status:r.status,location:r.headers.get('location'),body:await r.text()};
  };
 }
 const csrf=html=>{const m=html.match(/name="_csrf" value="([a-f0-9]{64})"/);assert.ok(m,html.slice(0,500));return m[1];};
 async function login(c,email,password){const v=await c('/login');assert.equal(v.status,200);const r=await c('/login',{_csrf:csrf(v.body),email,password});assert.equal(r.location,'/');}
 const admin=client(),employee=client(),other=client();
 assert.equal((await employee('/')).location,'/login');
 await login(admin,'admin@example.test',env.ADMIN_PASSWORD);
 const mg=await admin('/manage');assert.equal(mg.status,200);
 const ac=csrf(mg.body);
 const make=(name,email)=>admin('/manage/users',{_csrf:ac,name,email,password:'temporary-demo-2026',role:'employee',department:'Marketing',branch:'Alexandria',fingerprint:'42'});
 assert.equal((await make('Demo Employee','staff@example.test')).status,303);
 assert.equal((await make('Demo Other','other@example.test')).status,303);
 await login(employee,'staff@example.test','temporary-demo-2026');assert.equal((await employee('/')).location,'/password');
 assert.equal((await employee('/password',{_csrf:csrf((await employee('/password')).body),current:'temporary-demo-2026',password:'employee-changed-2026'})).location,'/');
 const dashboard=await employee('/');assert.equal(dashboard.status,200);assert.match(dashboard.body,/أهلاً، Demo Employee/);
 const ec=csrf(dashboard.body);
 assert.equal((await employee('/manage')).status,404);
 assert.equal((await employee('/punch',{_csrf:ec,action:'in'},{Origin:'https://another.example'})).status,403);
 assert.equal((await employee('/punch',{_csrf:'fake',action:'in'})).status,403);
 if(cairoNow().weekday<5){
  assert.equal((await employee('/punch',{_csrf:ec,action:'in'})).status,303);
  assert.equal((await employee('/punch',{_csrf:ec,action:'in'})).status,409);
  assert.equal((await employee('/punch',{_csrf:ec,action:'out'})).status,303);
  assert.match((await employee('/')).body,/مكتمل/);
 }
 assert.equal((await employee('/settings',{_csrf:ec,salary:'54321.58',divisor:'30'})).status,303);
 assert.match((await employee('/settings')).body,/54321\.58/);
 assert.doesNotMatch((await admin('/manage/user?id=2')).body,/54321\.58/);
 const today=cairoNow().day,nextDate=new Date(Date.parse(today)+864e5*7).toISOString().slice(0,10);
 const day=daysBetween(today,nextDate)[0];
 assert.equal((await employee('/requests',{_csrf:ec,type:'remote',day})).status,303);
 assert.equal((await employee('/requests/notified',{_csrf:ec,id:'1'})).status,303);
 await login(other,'other@example.test','temporary-demo-2026');
 assert.equal((await other('/password',{_csrf:csrf((await other('/password')).body),current:'temporary-demo-2026',password:'other-changed-2026'})).location,'/');
 const otherCsrf=csrf((await other('/requests')).body);
 assert.equal((await other('/requests/cancel',{_csrf:otherCsrf,id:'1'})).status,404);
 assert.equal((await admin('/manage/decision',{_csrf:ac,id:'1',status:'approved'})).status,303);
 assert.match((await employee('/requests')).body,/موافقة HR/);
});
