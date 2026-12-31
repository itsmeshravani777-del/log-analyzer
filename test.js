const {analyze}=require('./detector.js');
const row=(req,st,ua='Mozilla')=>`192.0.2.1 - - [30/Dec/2026:10:00:00 +0530] "${req} HTTP/1.1" ${st} 1 "-" "${ua}"`;
const types=t=>analyze(t).findings.map(f=>f.type);
const cases=[
 ['SQL injection',row("GET /a?id=1%27%20OR%20%271%27=%271",200),'SQL injection'],
 ['Cross-site scripting',row('GET /s?q=%3Cscript%3E',200),'Cross-site scripting'],
 ['Path traversal',row('GET /f?n=../../etc/passwd',403),'Path traversal'],
 ['Scanner user agent',row('GET /',200,'sqlmap/1.8'),'Scanner tool'],
 ['5 failed logins',Array(5).fill(row('POST /login',401)).join('\n'),'Brute-force login'],
 ['4 failed logins (below threshold)',Array(4).fill(row('POST /login',401)).join('\n'),null],
 ['5 missing pages',Array(5).fill(row('GET /x',404)).join('\n'),'Directory probing'],
 ['Normal request',row('GET /index.html',200),null]];
for(const [n,input,want] of cases){const got=types(input);console.log((want?got.includes(want):!got.length)?'PASS':'FAIL',n)}
