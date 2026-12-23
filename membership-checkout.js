'use strict';
(() => {
 const $=id=>document.getElementById(id);
 const plans={basic:{name:'Basic',scr:150,usd:'10.99'},standard:{name:'Standard',scr:250,usd:'17.99'},premium:{name:'Premium',scr:600,usd:'42.99'}};
 const chosen=type=>document.querySelector('input[name="'+type+'"]:checked')?.value;
 let options=null, reference=null, busy=false;
 const params=new URLSearchParams(location.search);
 if(Object.prototype.hasOwnProperty.call(plans,params.get('plan')))document.querySelector('input[name="plan"][value="'+params.get('plan')+'"]').checked=true;
 function message(text){$('message').textContent=text}
 function update(){
  const p=plans[chosen('plan')],bank=chosen('method')==='bank';
  $('summary-plan').textContent=p.name;
  $('summary-total').textContent=bank?'SCR '+p.scr:'USD '+p.usd;
  $('summary-note').textContent=bank?'Bank transfer in Seychelles rupees. Manual verification before access.':'One-time PayPal payment. Checkout in US dollars.';
  $('continue').textContent=bank?(options?.preview?'Try example transfer':'Generate payment instructions'):(options?.preview?'Preview PayPal checkout':'Continue to PayPal');
  $('continue').disabled=busy||!options;
 }
 function setSelectionLocked(lock){document.querySelectorAll('#plan-options input, #method-options input').forEach(i=>{i.disabled=lock||(i.id==='bank-method'&&!options?.preview&&!options?.bankAvailable)});$('continue').disabled=lock||busy||!options;}
 function changeSelection(){reference=null;$('transfer-panel').hidden=true;$('transfer-feedback').textContent='';setSelectionLocked(false);update();$('plan-options').scrollIntoView({block:'start',behavior:'smooth'});}
 function showTransfer(data,demo){
  reference=data.reference;
  $('beneficiary').textContent=data.beneficiary;
  $('bank-account').textContent=demo?'Not provided in preview':data.account;
  $('copy-account').hidden=demo;
  $('transfer-amount').textContent='SCR '+data.amount;
  $('transfer-reference').textContent=data.reference;
  $('copy-reference').hidden=demo;
  $('transfer-status').textContent=demo?'Example only — no payment':data.status==='paid'?'Payment verified':'Awaiting bank verification';
  $('transfer-message').textContent=demo?'This is what families will see once bank transfers are enabled. No invoice, transfer request or membership has been created.':'Use these instructions for your selected membership. This request is not proof that payment has been received.';
  $('transfer-steps').hidden=demo;
  $('transfer-caution').textContent=demo?'Do not transfer money using the example reference.':'Do not pay more than once for this reference. If a transfer was made, wait for verification or contact Aprann Tech.';
  $('refresh-status').hidden=demo;
  $('transfer-panel').hidden=false;setSelectionLocked(true);$('transfer-feedback').textContent='';
  $('transfer-panel').scrollIntoView({block:'start',behavior:'smooth'});
 }
 async function api(path,init){
  const r=await fetch(path,{credentials:'same-origin',cache:'no-store',...init});
  const data=await r.json();
  if(!r.ok)throw Error(data.error||'Unable to complete this request.');
  return data;
 }
 document.querySelectorAll('input[type=radio]').forEach(e=>e.addEventListener('change',()=>{message('');update()}));
 $('continue').addEventListener('click',async()=>{
  if(!options||busy)return;
  const plan=chosen('plan'),method=chosen('method'),p=plans[plan];
  message('');
  if(options.preview){
   if(method==='bank'){showTransfer({beneficiary:'Apranntech (business account)',amount:p.scr,reference:'DEMO-AT-'+plan.toUpperCase()+'-001'},true);}
   else{message('Example PayPal total: USD '+p.usd+'. No real checkout is opened from this preview.');}
   return;
  }
  if(!options.authenticated){message('Please sign in to your student account from the main website, then return to payment options.');return;}
  if(method==='paypal'){location.assign('/paypal-checkout?plan='+encodeURIComponent(plan));return}
  if(!options.bankAvailable){message('MCB bank transfer is not available yet. Use PayPal or contact Aprann Tech.');return}
  if(!window.confirm('Generate a bank transfer reference for '+p.name+' membership, SCR '+p.scr+'? This creates a pending request only. It does not transfer money.'))return;
  busy=true;setSelectionLocked(true);message('Generating your reference…');
  let shown=false;
  try{const data=await api('/api/mcb/transfer',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({plan})});showTransfer(data.payment,false);shown=true;message('Reference ready. Payment is not yet verified.');}
  catch(e){message(e.message+' If you already transferred money, do not pay again.');}
  finally{busy=false;if(!shown){setSelectionLocked(false);update()}}
 });
 $('change-selection').addEventListener('click',changeSelection);
 $('refresh-status').addEventListener('click',async()=>{
  if(!reference||!options||options.preview)return;
  const button=$('refresh-status');button.disabled=true;$('transfer-feedback').textContent='Checking…';
  try{const data=await api('/api/mcb/status?reference='+encodeURIComponent(reference));$('transfer-status').textContent=data.status==='paid'?'Payment verified':'Awaiting bank verification';$('transfer-feedback').textContent=data.status==='paid'?'Your payment has been approved. Return to your dashboard to check membership.':'The transfer has not yet been confirmed. No further payment is needed if you already transferred the funds.';}
  catch(e){$('transfer-feedback').textContent=e.message;}
  finally{button.disabled=false}
 });
 for(const [button,field] of [['copy-account','bank-account'],['copy-reference','transfer-reference']]){
  $(button).addEventListener('click',async()=>{try{await navigator.clipboard.writeText($(field).textContent);$('transfer-feedback').textContent='Copied.';}catch{$('transfer-feedback').textContent='Copy the displayed value manually.';}});
 }
 api('/api/mcb/options').then(data=>{
  options=data;
  $('preview-note').hidden=!data.preview;
  $('bank-method').disabled=!data.preview&&!data.bankAvailable;
  $('bank-description').textContent=data.preview?'Try the safe payment instructions example.':data.bankAvailable?'Pay in SCR using your bank or MCB Juice transfer to the Apranntech business account.':'Not yet enabled. Contact Aprann Tech for payment assistance.';
  if(data.preview||data.bankAvailable)$('bank-method').checked=true;
  if(!data.preview&&!data.authenticated)message('Please log in to your student account before paying.');
  update();
 }).catch(()=>{message('Payment options could not load. Please try again or contact Aprann Tech.');});
})();
