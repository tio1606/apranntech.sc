'use strict';
(() => {
const $=id=>document.getElementById(id);
const game=$('game-body'),view=$('game-view'),overview=$('overview');
const storageKey='apranntech-activity-progress-v1';
const ids=['daily','match','sheet','pc','flash','exam'];
const titles={daily:'Daily ICT challenge',match:'ICT Match-Up',sheet:'Spreadsheet Lab',pc:'Build a PC',flash:'Revision Flashcards',exam:'Exam Sprint'};
const intros={daily:'Five original ICT questions. Answer each one to see an explanation.',match:'Tap a term on the left, then tap the definition that matches it. Match all six pairs.',sheet:'Complete the cost formulas for the mini shop. Use the quantities and prices in the worksheet.',pc:'Read the job of each component and choose which part belongs in the highlighted slot.',flash:'Recall the answer before revealing it. Then mark whether you knew it or need to review.',exam:'Ten original ICT questions, with five minutes on the clock. Your score includes every question.'};
const escapeHTML=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const emptyProgress=()=>({best:{},days:{}});
let saveAvailable=true;
let progress=emptyProgress();
try {
  const raw=JSON.parse(localStorage.getItem(storageKey)||'null');
  if(raw&&typeof raw==='object'){
    for(const id of ids){const v=raw.best?.[id];if(typeof v==='number'&&Number.isFinite(v)&&v>=0&&v<=100)progress.best[id]=v;}
    for(const [date,score] of Object.entries(raw.days||{})){if(/^\d{4}-\d{2}-\d{2}$/.test(date)&&typeof score==='number'&&Number.isFinite(score)&&score>=0&&score<=100)progress.days[date]=score;}
  }
} catch {saveAvailable=false;}
function dateToday() {
  try {const p=new Intl.DateTimeFormat('en-CA',{timeZone:'Indian/Mahe',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date());return ['year','month','day'].map(k=>p.find(x=>x.type===k).value).join('-');}
  catch {return new Date().toISOString().slice(0,10);}
}
const dayNumber=date=>Math.floor(Date.parse(date+'T00:00:00Z')/86400000);
const dateFromDay=n=>new Date(n*86400000).toISOString().slice(0,10);
function streak(){
  let d=dayNumber(dateToday());
  if(!Object.prototype.hasOwnProperty.call(progress.days,dateFromDay(d)))d--;
  let n=0;
  while(n<400&&Object.prototype.hasOwnProperty.call(progress.days,dateFromDay(d))){n++;d--;}
  return n;
}
function save(){
  try {localStorage.setItem(storageKey,JSON.stringify(progress));}
  catch {saveAvailable=false;}
}
function updateOverview(){
  $('stat-done').textContent=ids.filter(id=>Object.hasOwn(progress.best,id)).length+'/6';
  const scores=Object.values(progress.best);$('stat-best').textContent=scores.length?Math.max(...scores)+'%':'—';
  $('stat-streak').textContent=streak();
  const today=dateToday();
  $('daily-date').textContent=new Intl.DateTimeFormat('en-GB',{day:'numeric',month:'short',timeZone:'UTC'}).format(new Date(today+'T00:00:00Z'));
  const hasToday=Object.hasOwn(progress.days,today);
  $('daily-message').textContent=hasToday?'Completed today! Your best score is '+progress.days[today]+'%. You can play again or return tomorrow for a new set.':'Five questions from different ICT topics. Come back tomorrow for a different set.';
  const dailyButton=document.querySelector('[data-start="daily"]');dailyButton.textContent=hasToday?'Play again →':"Start today's challenge →";
  document.querySelectorAll('[data-status]').forEach(el=>{const k=el.dataset.status;el.textContent=Object.hasOwn(progress.best,k)?'Best '+progress.best[k]+'%':'';});
  const badges=[
    ['🌱','First steps','Complete any activity',scores.length>=1],
    ['🛠','Practical pro','Finish both practical labs',Object.hasOwn(progress.best,'sheet')&&Object.hasOwn(progress.best,'pc')],
    ['📚','Revision ready','Finish flashcards and exam sprint',Object.hasOwn(progress.best,'flash')&&Object.hasOwn(progress.best,'exam')],
    ['⚡','Three-day streak','Complete 3 daily challenges in a row',streak()>=3]
  ];
  $('achievements').innerHTML=badges.map(([icon,name,label,earned])=>'<div class="achievement'+(earned?' earned':'')+'"><div class="achievement-icon" aria-hidden="true">'+(earned?icon:'🔒')+'</div><div><strong>'+name+'</strong><small>'+(earned?'Earned · ':'')+label+'</small></div></div>').join('');
  if(!saveAvailable)$('privacy-note').textContent='Your browser could not save progress. Activities still work, but results may be lost when you leave this page.';
}
function record(id,score,day){
  score=Math.max(0,Math.min(100,Math.round(score)));
  progress.best[id]=Math.max(progress.best[id]??0,score);
  if(id==='daily'){
    const date=day||dateToday();progress.days[date]=Math.max(progress.days[date]??0,score);
    // Keep the most recent year of daily results.
    const dates=Object.keys(progress.days).sort();dates.slice(0,Math.max(0,dates.length-366)).forEach(d=>delete progress.days[d]);
  }
  save();updateOverview();
}
const dailyBank=[
 ['Which device converts sound into electrical or digital signals?',['Speaker','Microphone','Monitor'],1,'A microphone is an input device that captures sound.'],
 ['Which is an example of application software?',['Word processor','CPU','RAM'],0,'A word processor helps users create and edit documents.'],
 ['What does HTTPS provide compared with HTTP?',['A faster keyboard','Encryption of the web connection','Unlimited storage'],1,'HTTPS uses encryption to protect data in transit between browser and website.'],
 ['Which storage device has no moving mechanical parts?',['Magnetic hard disk','DVD drive','Solid-state drive'],2,'An SSD uses solid-state flash memory rather than spinning disks.'],
 ['In a spreadsheet, what does =SUM(A1:A3) do?',['Adds A1 through A3','Finds the largest value','Counts every word'],0,'SUM adds the numerical values in the specified range.'],
 ['Which database field is most suitable as a unique student identifier?',['Student first name','Student ID','Class name'],1,'A unique ID can identify one record even if two students share a name.'],
 ['Which output device produces a hard copy?',['Touchpad','Scanner','Printer'],2,'A printer converts digital information into printed output.'],
 ['What is the purpose of a firewall?',['Filter network traffic','Store spreadsheets','Increase monitor brightness'],0,'Firewalls apply rules to incoming and outgoing network traffic.'],
 ['What does a spreadsheet cell address B4 mean?',['Row B, column 4','Column B, row 4','The fourth worksheet'],1,'Spreadsheet addresses normally use a column letter and row number.'],
 ['Which is a safe response to a suspicious email attachment?',['Open it immediately','Forward it to classmates','Do not open it and verify the sender'],2,'Unexpected attachments may carry malware. Verify the sender through a trusted method.'],
 ['What is the purpose of a backup?',['To recover files if the originals are lost','To delete documents','To change the screen resolution'],0,'A separate backup allows important data to be restored.'],
 ['Which network normally connects devices within one school building?',['WAN','LAN','GPS'],1,'A local area network serves a limited location.'],
 ['Which validation method checks that a required field is not empty?',['Range check','Format check','Presence check'],2,'A presence check ensures that a required field has a value.'],
 ['What does an operating system do?',['Manages hardware and software resources','Prints paper without a printer','Stores only photos'],0,'An operating system manages resources and provides services to applications.'],
 ['In a database, what is a record?',['One character','A set of fields describing one item','A monitor display'],1,'A record groups related fields for one entity or item.'],
 ['Which tool helps you find files and folders on a computer?',['Media player','Calculator','File manager'],2,'A file manager helps you browse, move and organise files.'],
 ['What should you do before publishing a photo of another student?',['Ask permission and follow privacy rules','Include their personal details','Post first and ask later'],0,'Respect others’ privacy and follow appropriate consent and school rules.'],
 ['Which feature lets you quickly arrange spreadsheet rows from lowest to highest?',['Spell check','Sort','Animation'],1,'Sorting rearranges the order of records or rows.'],
 ['Which device routes data between networks?',['Keyboard','Webcam','Router'],2,'A router forwards packets between different networks.'],
 ['What does a word processor’s Find function do?',['Locates specific text','Changes every font automatically','Creates a backup'],0,'Find searches a document for specific characters or words.']
];
const examBank=[
 ['A shop uses a barcode reader at its checkout. Why is this more suitable than typing each code?',['It reduces manual data entry','It automatically creates more products','It makes all prices lower','It prints the receipt itself'],0,'Automatic barcode input can be faster and reduce typing errors.'],
 ['Which type of memory normally loses its contents when the computer is switched off?',['ROM','SSD','RAM','Flash drive'],2,'RAM is volatile working memory.'],
 ['A school records exam marks from 0 to 100. Which validation check is most suitable for the value 106?',['Presence','Range','Length','Check digit'],1,'A range check rejects values outside the permitted numerical limits.'],
 ['A student wants to keep cell B1 fixed when copying a formula down. Which reference should they use?',['B1','B2','1B','$B$1'],3,'An absolute reference $B$1 locks the column and row.'],
 ['A database query selects records where Class = "S5". What is the purpose of this condition?',['Filter to matching records','Delete other students','Create a new password','Sort every record by name'],0,'A query condition filters records to those meeting its criteria.'],
 ['Which method best protects files stored on a stolen laptop from unauthorised reading?',['Increasing brightness','Renaming the files','Encrypting the drive','Adding more RAM'],2,'Encryption makes stored information difficult to read without the appropriate key.'],
 ['Why might a school use a wired network for fixed desktop computers?',['It always costs nothing','It can give stable connections and avoid wireless interference','It prevents all cyber attacks','It removes the need for a router'],1,'A wired connection can provide stable performance and is less affected by wireless interference.'],
 ['A teacher wants to compare the total marks of six classes. Which chart is most suitable?',['Scatter plot of two continuous variables','A blank chart','A line graph of time','Bar chart'],3,'Bars make comparisons between separate categories clear.'],
 ['Which is an example of authentication?',['Checking a password before granting access','Creating a chart','Backspacing a word','Opening a public document'],0,'Authentication checks a user’s identity before allowing access.'],
 ['Which action helps reduce repetitive strain when using a computer?',['Typing as quickly as possible','Using a suitable workstation and taking breaks','Holding the mouse tightly','Working continuously without changing position'],1,'An ergonomic setup and regular changes of posture can help reduce strain.']
];
const dailyQuestions=date=>{
  // Deterministic Fisher-Yates selection: the same five questions on every device
  // for that Seychelles calendar date, with a different ordering on other days.
  let seed=(dayNumber(date)^0x9e3779b9)>>>0;
  const items=dailyBank.slice();
  for(let i=items.length-1;i>0;i--){
    seed=(Math.imul(seed,1664525)+1013904223)>>>0;
    const j=Math.floor(seed/4294967296*(i+1));
    [items[i],items[j]]=[items[j],items[i]];
  }
  return items.slice(0,5);
};
const pairs=[
 ['CPU','Processes instructions'],['RAM','Temporary working memory'],['SSD','Non-volatile solid-state storage'],['Router','Connects different networks'],['Operating system','Manages computer resources'],['Firewall','Filters network traffic']
];
const hardware=[
 {name:'CPU',ico:'CPU',job:'Processes instructions and performs calculations.',why:'The CPU executes program instructions and calculations.'},
 {name:'RAM',ico:'RAM',job:'Temporarily holds programs and data currently in use.',why:'RAM is fast working memory and usually loses its contents without power.'},
 {name:'SSD',ico:'SSD',job:'Keeps files and software even after the computer is switched off.',why:'An SSD provides non-volatile storage with no moving mechanical parts.'},
 {name:'Power supply',ico:'PSU',job:'Converts incoming electrical power for the computer components.',why:'The PSU supplies suitable electrical power to the computer’s components.'},
 {name:'GPU',ico:'GPU',job:'Processes graphics for displays and visual applications.',why:'The GPU specialises in graphics processing.'}
];
const flashcards=[
 ['What is hardware?','The physical components of a computer system.'],
 ['What is software?','Programs and instructions that tell a computer what to do.'],
 ['What is an input device?','A device used to enter data or instructions into a computer.'],
 ['What is a LAN?','A local area network connecting devices in a limited area.'],
 ['What is a WAN?','A wide area network that connects devices or networks across large distances.'],
 ['What is RAM?','Volatile memory used for data and instructions currently in use.'],
 ['What is a primary key?','A field or combination of fields that uniquely identifies a database record.'],
 ['What is validation?','Checks whether data is reasonable or follows specified rules; it cannot guarantee accuracy.'],
 ['What is verification?','Checks that data has been copied or entered correctly from its source.'],
 ['What is an absolute cell reference?','A reference such as $A$1 that stays fixed when a formula is copied.'],
 ['What is phishing?','A deceptive attempt to obtain information or cause an unsafe action, often through messages.'],
 ['Why are backups important?','They allow files to be recovered after loss, damage or other problems.']
];
const shuffle=items=>{const out=items.slice();for(let i=out.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[out[i],out[j]]=[out[j],out[i]];}return out;};
let session=null,timer=null;
function stopTimer(){if(timer!==null){clearInterval(timer);timer=null;}}
function start(id){
  if(!ids.includes(id))return;
  stopTimer();session={id,finished:false};
  if(id==='daily'||id==='exam'){
    session.date=dateToday();session.questions=id==='daily'?dailyQuestions(session.date):examBank;session.index=0;session.score=0;session.picked=null;
    if(id==='exam')session.deadline=Date.now()+300000;
  }else if(id==='match'){
    session.matched=[];session.selected=null;session.attempts=0;session.order=shuffle(pairs.map((_,i)=>i));session.feedback='Select a term to begin.';session.wrong=null;
  }else if(id==='sheet'){session.formulas=['','','',''];session.checked=[false,false,false,false];session.hasChecked=false;session.hint=false;}
  else if(id==='pc'){session.step=0;session.attempts=0;session.order=shuffle(hardware.map((_,i)=>i));session.feedback='';session.wrong=null;session.placed=false;}
  else if(id==='flash'){session.index=0;session.known=0;session.revealed=false;}
  overview.hidden=true;view.hidden=false;$('hero').hidden=true;$('game-title').textContent=titles[id];$('game-intro').textContent=intros[id];render();$('game-title').focus({preventScroll:true});window.scrollTo({top:0,behavior:'instant'});
  if(id==='exam'){timer=setInterval(tick,250);tick();}
}
function back(){
  if(session&&!session.finished&&session.id==='exam'&&!window.confirm('Leave this timed exam? Your current attempt will not be saved.'))return;
  stopTimer();session=null;overview.hidden=false;view.hidden=true;$('hero').hidden=false;updateOverview();window.scrollTo({top:0,behavior:'instant'});document.querySelector('[data-start="daily"]').focus({preventScroll:true});
}
function progressBar(label,current,max){
  return '<div class="progress-info"><span>'+escapeHTML(label)+'</span><span id="activity-progress-value">'+current+' / '+max+'</span></div><div id="activity-progress-track" class="progress-track" role="progressbar" aria-label="Activity progress" aria-valuemin="0" aria-valuemax="'+max+'" aria-valuenow="'+current+'"><i id="activity-progress-fill" style="width:'+Math.round(current/max*100)+'%"></i></div>';
}
function finish(correct,total,summary,timeout=false){
  if(!session||session.finished)return;
  stopTimer();session.finished=true;const score=Math.round(correct/total*100);record(session.id,score,session.date);
  const title=timeout?'Time is up!':score===100?'Excellent work!':score>=70?'Great progress!':'Keep practising!';
  game.innerHTML='<div class="result" role="status"><div class="result-icon" aria-hidden="true">'+(score===100?'🏆':'⭐')+'</div><h3>'+title+'</h3><strong>'+score+'%</strong><p>'+escapeHTML(summary)+'</p><p>Result recorded '+(saveAvailable?'on this device.':'for this visit.')+'</p></div><div class="actions"><button type="button" class="secondary" data-action="home">All activities</button><button type="button" class="primary" data-action="retry">Play again</button></div>';
  game.querySelector('button')?.focus({preventScroll:true});
}
function render(){if(!session||session.finished)return;switch(session.id){case 'daily':case 'exam':return renderQuiz();case 'match':return renderMatch();case 'sheet':return renderSheet();case 'pc':return renderPC();case 'flash':return renderFlash();}}
function tick(){
  if(!session||session.id!=='exam'||session.finished){stopTimer();return;}
  const seconds=Math.max(0,Math.ceil((session.deadline-Date.now())/1000));
  const el=$('timer');if(el){el.textContent=Math.floor(seconds/60)+':'+String(seconds%60).padStart(2,'0');el.classList.toggle('low',seconds<=60);}
  if(seconds===0)finish(session.score,session.questions.length,session.score+' correct out of '+session.questions.length+' questions. Unanswered questions do not score.',true);
}
function renderQuiz(){
  const q=session.questions[session.index],answered=session.picked!==null,total=session.questions.length;
  const timerMarkup=session.id==='exam'?'<span class="timer" id="timer" aria-label="Time remaining">5:00</span>':'';
  game.innerHTML='<div class="progress-info"><span>Question '+(session.index+1)+' of '+total+'</span><span>Score: '+session.score+'</span>'+timerMarkup+'</div><div class="progress-track" role="progressbar" aria-label="Questions answered" aria-valuemin="0" aria-valuemax="'+total+'" aria-valuenow="'+(session.index+(answered?1:0))+'"><i style="width:'+((session.index+(answered?1:0))/total*100)+'%"></i></div><p class="question">'+escapeHTML(q[0])+'</p><div class="answers">'+q[1].map((a,i)=>'<button type="button" class="answer'+(answered?(i===q[2]?' right':i===session.picked?' wrong':''):'')+'" data-answer="'+i+'" '+(answered?'disabled':'')+'><span class="letter" aria-hidden="true">'+String.fromCharCode(65+i)+'</span>'+escapeHTML(a)+(answered&&i===q[2]?' <strong aria-label="Correct answer">✓</strong>':'')+'</button>').join('')+'</div>'+(answered?'<div class="feedback '+(session.picked===q[2]?'good':'bad')+'" role="status"><strong>'+(session.picked===q[2]?'Correct!':'Not quite.')+'</strong> '+escapeHTML(q[3])+'</div><div class="actions"><button class="primary" type="button" data-action="next">'+(session.index===total-1?'See result':'Next question →')+'</button></div>':'');
  if(session.id==='exam')tick();
}
function renderMatch(){
  const m=session;
  const termButton=(i)=>'<button type="button" class="pair'+(m.matched.includes(i)?' right':m.selected===i?' selected':'')+'" data-term="'+i+'" aria-pressed="'+(m.selected===i)+'" '+(m.matched.includes(i)?'disabled':'')+'>'+escapeHTML(pairs[i][0])+(m.matched.includes(i)?' ✓':'')+'</button>';
  const defButton=(i)=>'<button type="button" class="pair'+(m.matched.includes(i)?' right':m.wrong===i?' wrong':'')+'" data-definition="'+i+'" '+(m.matched.includes(i)?'disabled':'')+'>'+escapeHTML(pairs[i][1])+(m.matched.includes(i)?' ✓':'')+'</button>';
  game.innerHTML=progressBar('Pairs matched',m.matched.length,pairs.length)+'<div class="match-layout"><div class="match-col"><h3>ICT term</h3><div class="match-col-list">'+pairs.map((_,i)=>termButton(i)).join('')+'</div></div><div class="match-col"><h3>Definition</h3><div class="match-col-list">'+m.order.map(defButton).join('')+'</div></div></div><p class="feedback match-feedback" role="status">'+escapeHTML(m.feedback)+'</p>'+(m.matched.length===pairs.length?'<div class="actions"><button type="button" class="primary" data-action="match-result">See result</button></div>':'');
}
const formulaRows=[
 {cell:'D2',label:'Notebook cost',expected:['=B2*C2','=C2*B2'],value:36,hint:'Multiply B2 by C2.'},
 {cell:'D3',label:'Pencil cost',expected:['=B3*C3','=C3*B3'],value:20,hint:'Multiply B3 by C3.'},
 {cell:'D4',label:'Folder cost',expected:['=B4*C4','=C4*B4'],value:30,hint:'Multiply B4 by C4.'},
 {cell:'D5',label:'Grand total',expected:['=SUM(D2:D4)','=D2+D3+D4','=SUM(D2,D3,D4)'],value:86,hint:'Add the cost cells D2 to D4 using SUM.'}
];
function normalizeFormula(value){return value.trim().toUpperCase().replace(/\s/g,'').replace(/\$/g,'');}
function checkFormula(value,i){return formulaRows[i].expected.includes(normalizeFormula(value));}
function readForm(){formulaRows.forEach((_,i)=>{const f=$('formula-'+i);if(f)session.formulas[i]=f.value;});}
function renderSheet(){
  const s=session;
  const displayed=(i)=>s.hasChecked&&s.checked[i]&&(i!==3||s.checked.slice(0,3).every(Boolean))?'SCR '+formulaRows[i].value:'—';
  const entry=(f,i)=>'<div class="formula-cell'+(s.hasChecked?(s.checked[i]?' pass':' fail'):'')+'"><label for="formula-'+i+'">'+f.cell+' · '+f.label+'</label><input id="formula-'+i+'" autocomplete="off" spellcheck="false" autocapitalize="off" maxlength="80" placeholder="Enter formula" type="text" value="'+escapeHTML(s.formulas[i])+'"><p class="cell-feedback" id="feedback-'+i+'">'+(s.hasChecked?(s.checked[i]?(i===3&&!s.checked.slice(0,3).every(Boolean)?'✓ Formula correct; finish the cost cells.':'✓ Correct · SCR '+f.value):'Try again. '+(s.hint?f.hint:'Check the cell references.')):'Start with =')+'</p></div>';
  game.innerHTML=progressBar('Formulas correct',s.checked.filter(Boolean).length,4)+'<div class="worksheet-wrap"><table class="worksheet" aria-label="Mini shop spreadsheet"><thead><tr><th style="width:29px"></th><th scope="col">A · Item</th><th scope="col">B · Qty</th><th scope="col">C · Unit price</th><th scope="col">D · Cost</th></tr></thead><tbody><tr><td>2</td><td>Notebooks</td><td>3</td><td>12</td><td id="sheet-output-0">'+displayed(0)+'</td></tr><tr><td>3</td><td>Pencils</td><td>5</td><td>4</td><td id="sheet-output-1">'+displayed(1)+'</td></tr><tr><td>4</td><td>Folders</td><td>2</td><td>15</td><td id="sheet-output-2">'+displayed(2)+'</td></tr><tr><td>5</td><td colspan="3"><strong>Total</strong></td><td id="sheet-output-3">'+displayed(3)+'</td></tr></tbody></table></div><form id="formula-form" autocomplete="off"><div class="formula-grid">'+formulaRows.map(entry).join('')+'</div>'+(s.hint?'<p class="hint" role="status">Example: =B2*C2 multiplies the quantity in B2 by the unit price in C2. In the total cell, try SUM with a range of cells.</p>':'')+'<div class="actions"><button type="button" class="secondary" data-action="hint">Show hint</button><button type="submit" class="primary">Check formulas</button></div></form>'+(s.hasChecked?'<p class="feedback" id="sheet-status" role="status">'+s.checked.filter(Boolean).length+' of 4 formulas correct. '+(s.checked.every(Boolean)?'Well done! The grand total is SCR 86.':'Fix the remaining cells and check again.')+'</p>':'')+(s.checked.every(Boolean)?'<div class="actions"><button class="primary green" type="button" data-action="sheet-result">Complete the lab →</button></div>':'')+'<p class="privacy-note">This is a guided formula simulator, not a full spreadsheet editor. It checks multiplication of the required cells and a SUM or addition formula for the total.</p>';
}
function renderPC(){
  const s=session,h=hardware[s.step],built=s.step+(s.placed?1:0);
  const slots=hardware.map((item,i)=>{
    const filled=i<s.step||(i===s.step&&s.placed);
    return '<div class="pc-slot'+(filled?' filled':i===s.step?' target':'')+'"><span>'+ (filled?escapeHTML(item.name):'Slot '+(i+1))+'</span><span>'+ (filled?'✓':i===s.step?'Add part':'Empty')+'</span></div>';
  }).join('');
  const opts=s.order.map(i=>'<button type="button" class="hardware-part'+(s.placed&&i===s.step?' right':s.wrong===i?' wrong':'')+'" data-part="'+i+'" '+(i<s.step||s.placed?'disabled':'')+'><span class="part-ico" aria-hidden="true">'+hardware[i].ico+'</span>'+escapeHTML(hardware[i].name)+(i<s.step?' ✓':'')+'</button>').join('');
  game.innerHTML=progressBar('Components installed',built,hardware.length)+'<div class="pc-layout"><div class="pc-case" aria-label="Virtual computer case"><h3>Virtual computer case</h3>'+slots+'</div><div><p class="question">'+escapeHTML(h.job)+'</p><div class="part-options">'+opts+'</div></div></div>'+(s.feedback?'<p class="feedback '+(s.placed?'good':'bad')+'" role="status">'+escapeHTML(s.feedback)+'</p>':'')+(s.placed?'<div class="actions"><button class="primary" type="button" data-action="pc-next">'+(s.step===hardware.length-1?'Complete your PC':'Next component →')+'</button></div>':'');
}
function renderFlash(){
  const s=session,f=flashcards[s.index];
  game.innerHTML=progressBar('Flashcards reviewed',s.index,flashcards.length)+'<button type="button" class="flashcard" data-action="flip" aria-expanded="'+s.revealed+'"><small>'+(s.revealed?'Answer':'Question '+(s.index+1))+'</small><strong>'+escapeHTML(s.revealed?f[1]:f[0])+'</strong><span>'+(s.revealed?'Tap to see question':'Tap to reveal answer')+'</span></button>'+(s.revealed?'<div class="flash-review"><button type="button" class="secondary" data-action="review">Review again</button><button type="button" class="primary green" data-action="know">Got it ✓</button></div>':'<p class="privacy-note">Think of your answer, then tap the card to check it.</p>');
}
document.querySelectorAll('[data-start]').forEach(btn=>btn.addEventListener('click',()=>start(btn.dataset.start)));
$('back-game').addEventListener('click',back);
game.addEventListener('submit',e=>{
  if(e.target.id!=='formula-form'||session?.id!=='sheet'||session.finished)return;e.preventDefault();readForm();session.checked=session.formulas.map(checkFormula);session.hasChecked=true;render();
  const first=session.checked.indexOf(false);if(first!==-1)$('formula-'+first)?.focus({preventScroll:true});else game.querySelector('[data-action="sheet-result"]')?.focus({preventScroll:true});
});
game.addEventListener('input',e=>{
  if(session?.id!=='sheet'||session.finished||!e.target.id.startsWith('formula-'))return;
  const i=Number(e.target.id.slice(8));if(!Number.isInteger(i)||i<0||i>3)return;session.formulas[i]=e.target.value;
  if(session.hasChecked){session.checked[i]=false;const resultButton=game.querySelector('[data-action="sheet-result"]');if(resultButton)resultButton.disabled=true;const box=e.target.closest('.formula-cell');box?.classList.remove('pass','fail');$('feedback-'+i).textContent='Edited. Check formulas again.';const output=$('sheet-output-'+i);if(output)output.textContent='—';if(i<3){const total=$('sheet-output-3');if(total)total.textContent='—';}const n=session.checked.filter(Boolean).length;$('activity-progress-value').textContent=n+' / 4';$('activity-progress-track').setAttribute('aria-valuenow',String(n));$('activity-progress-fill').style.width=(n/4*100)+'%';$('sheet-status').textContent='Formula edited. Check all formulas again.';}
});
game.addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b||b.disabled||!session)return;
  const a=b.dataset.action,s=session;
  if(a==='retry'){start(s.id);return;}if(a==='home'){back();return;}if(s.finished)return;
  if(s.id==='daily'||s.id==='exam'){
    if(s.id==='exam'&&Date.now()>=s.deadline){tick();return;}
    if(b.dataset.answer!==undefined&&s.picked===null){s.picked=Number(b.dataset.answer);if(s.picked===s.questions[s.index][2])s.score++;render();game.querySelector('[data-action="next"]')?.focus({preventScroll:true});}
    else if(a==='next'&&s.picked!==null){s.index++;s.picked=null;if(s.index>=s.questions.length)finish(s.score,s.questions.length,s.score+' correct out of '+s.questions.length+' questions.');else{render();game.querySelector('.answer')?.focus({preventScroll:true});}}
  }else if(s.id==='match'){
    if(b.dataset.term!==undefined){const i=Number(b.dataset.term);if(s.matched.includes(i))return;s.selected=i;s.wrong=null;s.feedback='Now select the definition for '+pairs[i][0]+'.';render();game.querySelector('[data-term="'+i+'"]')?.focus({preventScroll:true});}
    else if(b.dataset.definition!==undefined){const i=Number(b.dataset.definition);if(s.matched.includes(i))return;if(s.selected===null){s.feedback='Select an ICT term first.';render();return;}s.attempts++;if(i===s.selected){s.matched.push(i);s.selected=null;s.wrong=null;s.feedback='Correct match! '+pairs[i][0]+': '+pairs[i][1]+'.';}else{s.wrong=i;s.feedback='Not quite. Keep the selected term and try another definition.';}render();if(s.matched.length===pairs.length){game.querySelector('[data-action="match-result"]')?.focus({preventScroll:true});}}
    else if(a==='match-result'&&s.matched.length===pairs.length)finish(pairs.length,s.attempts,pairs.length+' pairs matched in '+s.attempts+' attempts.');
  }else if(s.id==='sheet'){
    if(a==='hint'){readForm();s.hint=true;render();}else if(a==='sheet-result'&&s.checked.every(Boolean))finish(4,4,'All four formulas are correct. Your mini shop total is SCR 86.');
  }else if(s.id==='pc'){
    if(b.dataset.part!==undefined&&!s.placed){const i=Number(b.dataset.part);if(i<s.step)return;s.attempts++;if(i===s.step){s.placed=true;s.wrong=null;s.feedback='Correct! '+hardware[i].why;}else{s.wrong=i;s.feedback='Not quite. Think about the component’s job, then choose again.';}render();if(s.placed)game.querySelector('[data-action="pc-next"]')?.focus({preventScroll:true});}
    else if(a==='pc-next'&&s.placed){s.step++;s.placed=false;s.feedback='';if(s.step===hardware.length)finish(hardware.length,s.attempts,'All '+hardware.length+' components installed in '+s.attempts+' attempts.');else render();}
  }else if(s.id==='flash'){
    if(a==='flip'){s.revealed=!s.revealed;render();game.querySelector('[data-action="flip"]')?.focus({preventScroll:true});}
    else if(s.revealed&&(a==='review'||a==='know')){if(a==='know')s.known++;s.index++;s.revealed=false;if(s.index===flashcards.length)finish(s.known,flashcards.length,'You recognised '+s.known+' of '+flashcards.length+' cards. '+(flashcards.length-s.known)+' to review again.');else{render();game.querySelector('[data-action="flip"]')?.focus({preventScroll:true});}}
  }
});
updateOverview();
})();
