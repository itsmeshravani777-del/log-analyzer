const RULES=[
 {name:'SQL injection',sev:'High',re:/(union(\s|\+)+select|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d+\)|information_schema)/i,fix:'Use parameterised queries and validate input.'},
 {name:'Cross-site scripting',sev:'High',re:/(<script|javascript:|onerror\s*=|onload\s*=)/i,fix:'Encode output and set a Content-Security-Policy.'},
 {name:'Path traversal',sev:'High',re:/(\.\.\/|\.\.\\|\/etc\/passwd)/i,fix:'Never build file paths from user input.'},
 {name:'Scanner tool',sev:'Medium',re:/(sqlmap|nikto|nmap|gobuster|dirbuster)/i,fix:'Block or rate-limit the source address.'}
];
const LINE=/^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (.*?)(?: HTTP\/[\d.]+)?" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/;
function decode(s){try{return decodeURIComponent(s.replace(/\+/g,' '))}catch(e){return s}}
function analyze(text){
 const findings=[],fails={},missing={},ips={};let parsed=0,skipped=0;
 text.split(/\r?\n/).forEach((raw,i)=>{
  if(!raw.trim())return;
  const m=raw.match(LINE);
  if(!m){skipped++;return}
  parsed++;
  const [,ip,,method,path,status,agent='']=m;
  ips[ip]=(ips[ip]||0)+1;
  const hay=decode(path)+' '+agent;
  RULES.forEach(r=>{if(r.re.test(hay))findings.push({type:r.name,sev:r.sev,ip,line:i+1,evidence:raw,fix:r.fix})});
  if((status==='401'||status==='403')&&method==='POST')(fails[ip]=fails[ip]||[]).push([i+1,raw]);
  if(status==='404')(missing[ip]=missing[ip]||[]).push([i+1,raw]);
 });
 const burst=(map,type,sev,fix)=>Object.entries(map).forEach(([ip,l])=>{
  if(l.length>=5)findings.push({type,sev,ip,line:l[0][0],evidence:l.length+' events, first: '+l[0][1],fix})});
 burst(fails,'Brute-force login','High','Add rate limiting, lockout and MFA.');
 burst(missing,'Directory probing','Medium','Rate-limit repeated 404s and hide unused paths.');
 findings.sort((a,b)=>(a.sev==='High'?0:1)-(b.sev==='High'?0:1)||a.line-b.line);
 return{parsed,skipped,ips,findings};
}
if(typeof module!=='undefined')module.exports={analyze};
