import {DatabaseSync} from 'node:sqlite';
import {mkdirSync} from 'node:fs';
import {join} from 'node:path';
export function openDB(path){
  if(path!==':memory:') mkdirSync(path,{recursive:true,mode:0o700});
  const db=new DatabaseSync(path===':memory:'?path:join(path,'attendance.sqlite'));
  db.exec(`
  PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
  CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT NOT NULL UNIQUE COLLATE NOCASE,name TEXT NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','hr','employee')),active INTEGER NOT NULL DEFAULT 1,must_change INTEGER NOT NULL DEFAULT 0,department TEXT NOT NULL,branch TEXT NOT NULL,fingerprint TEXT NOT NULL,shift_start TEXT,work_minutes INTEGER,salary REAL,divisor INTEGER,annual_days REAL,remote_days INTEGER);
  CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),csrf TEXT NOT NULL,expires INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),day TEXT NOT NULL,in_at TEXT,out_at TEXT,in_time TEXT,out_time TEXT,shift_start TEXT NOT NULL,work_minutes INTEGER NOT NULL,grace INTEGER NOT NULL,multiplier INTEGER NOT NULL,kind TEXT NOT NULL DEFAULT 'punch' CHECK(kind IN ('punch','unexcused_absence')),occurrence INTEGER,absence_decision TEXT,UNIQUE(user_id,day));
  CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),type TEXT NOT NULL,day TEXT NOT NULL,end_day TEXT NOT NULL,minutes INTEGER NOT NULL DEFAULT 0,reason TEXT NOT NULL DEFAULT '',emergency INTEGER NOT NULL DEFAULT 0,status TEXT NOT NULL DEFAULT 'draft',created_at TEXT NOT NULL,decided_at TEXT,sent_at TEXT);
  CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,user_id INTEGER REFERENCES users(id),event TEXT NOT NULL,target TEXT NOT NULL,at TEXT NOT NULL);
  CREATE INDEX IF NOT EXISTS attendance_user_day ON attendance(user_id,day);
  CREATE INDEX IF NOT EXISTS requests_user_day ON requests(user_id,day,end_day);
  CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
  `);
  const insert=db.prepare('INSERT OR IGNORE INTO settings VALUES(?,?)');
  for(const [k,v] of Object.entries({shiftStart:'09:00',workMinutes:480,grace:30,multiplier:3,dailyDivisor:'',annualDays:'',remoteDays:'',absenceReset:'manual'}))insert.run(k,String(v));
  return db;
}
