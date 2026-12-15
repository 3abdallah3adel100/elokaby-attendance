import test from 'node:test';
import assert from 'node:assert/strict';
import {latePenalty,absencePenalty,deduction,daysBetween,validDate,cairoNow,timelyPermission} from './policy.mjs';
test('grace is inclusive; after grace multiply total minutes from shift start',()=>{
 assert.equal(latePenalty('09:30'),0);assert.equal(latePenalty('09:31'),93);assert.equal(latePenalty('09:35'),105);
 assert.equal(latePenalty('09:35','09:00',30,3,true),0);
 assert.equal(latePenalty('10:31','10:00'),93);
 assert.equal(latePenalty(null),0);
});
test('confirmed absence rules and third decision',()=>{
 assert.equal(absencePenalty(1),1);assert.equal(absencePenalty(2),3);assert.equal(absencePenalty(3),null);
 assert.equal(absencePenalty(3,'six_days'),6);
});
test('time always computable and money only when both required settings exist',()=>{
 assert.deepEqual(deduction({minutes:120,absenceDays:1,unpaidDays:0,workMinutes:480,salary:null,divisor:30}),{days:1.25,amount:null});
 assert.equal(deduction({minutes:120,absenceDays:1,unpaidDays:0,workMinutes:480,salary:30000,divisor:30}).amount,1250);
});
test('Cairo clock and weekend exclusion',()=>{
 assert.deepEqual(cairoNow(new Date('2026-12-15T07:30:00Z')),{day:'2026-12-15',time:'09:30',weekday:2});
 assert.deepEqual(daysBetween('2026-12-17','2026-12-21'),['2026-12-17','2026-12-20','2026-12-21']);
 assert.equal(validDate('2026-02-30'),false);
});
test('an emergency notice must predate arrival to exempt lateness',()=>{
 const permission={status:'notified',type:'late_login',emergency:1,sent_at:'2026-12-15T07:31:00Z',minutes:60};
 assert.equal(timelyPermission(permission,'2026-12-15T07:30:00Z'),false);
 assert.equal(timelyPermission(permission,'2026-12-15T07:32:00Z'),true);
 assert.equal(timelyPermission({...permission,emergency:0},'2026-12-15T07:32:00Z'),false);
});
