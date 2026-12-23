'use strict';
(() => {
  // Installation is always initiated by a real user gesture.
  let installPrompt=null;
  let installed=window.matchMedia('(display-mode: standalone)').matches||navigator.standalone===true;
  const installButtons=()=>Array.from(document.querySelectorAll('[data-at-install]'));
  function refreshInstallState(){
    installButtons().forEach(btn=>{
      btn.hidden=installed;
      if(!installed)btn.textContent=installPrompt?'Install Aprann Tech':'Install app';
    });
    document.querySelectorAll('[data-at-installed]').forEach(el=>{el.hidden=!installed;});
  }
  window.addEventListener('beforeinstallprompt',event=>{event.preventDefault();installPrompt=event;refreshInstallState();});
  window.addEventListener('appinstalled',()=>{installed=true;installPrompt=null;refreshInstallState();closeInstallDialog();});
  const media=window.matchMedia('(display-mode: standalone)');
  const onModeChange=()=>{installed=media.matches||navigator.standalone===true;refreshInstallState();};
  if(media.addEventListener)media.addEventListener('change',onModeChange);else if(media.addListener)media.addListener(onModeChange);

  function closeInstallDialog(){const d=document.getElementById('at-install-dialog');if(d?.open)d.close();}
  function showInstallHelp(){
    let d=document.getElementById('at-install-dialog');
    if(!d){
      d=document.createElement('dialog');
      d.id='at-install-dialog';d.className='at-install-dialog';d.setAttribute('aria-labelledby','at-install-title');
      d.innerHTML='<div class="at-install-dialog-head"><h2 id="at-install-title">Aprann Tech on your phone</h2><button type="button" data-at-close aria-label="Close installation guide">✕</button></div><p>Use Aprann Tech directly from your home screen, with no app store download.</p><h3>Android · Chrome</h3><ol><li>Open this website in Chrome (not inside a messaging or social media app).</li><li>Tap the three-dot menu (⋮).</li><li>Choose <strong>Install and create shortcut</strong> or <strong>Install app / Add to Home screen</strong>, then confirm.</li></ol><h3>iPhone / iPad · Safari</h3><ol><li>Open this website in Safari.</li><li>Open Share and choose <strong>Add to Home Screen</strong>.</li><li>If shown, turn on <strong>Open as Web App</strong>, then tap Add.</li></ol><p class="at-offline-note"><strong>Free practice offline:</strong> once the app saves its public activities, they can work without a connection. Login, lessons, memberships and account features still require internet access.</p><p class="at-preview-note" data-at-preview-note hidden>You are using a preview address. If you install it now, it will be separate from the final app. Install again from apranntech.com after the relaunch.</p>';
      document.body.appendChild(d);
      if(location.hostname.endsWith('.workers.dev'))d.querySelector('[data-at-preview-note]').hidden=false;
      d.querySelector('[data-at-close]').addEventListener('click',()=>d.close());
      d.addEventListener('click',e=>{if(e.target===d)d.close();});
    }
    if(typeof d.showModal==='function'){if(!d.open)d.showModal();}
    else window.alert('Android: open in Chrome and use the three-dot menu to Install app or Add to Home screen. iPhone: open in Safari, Share, Add to Home Screen. Install the final app from apranntech.com after launch.');
  }
  installButtons().forEach(btn=>btn.addEventListener('click',async()=>{
    if(installed)return;
    if(!installPrompt){showInstallHelp();return;}
    const prompt=installPrompt;installPrompt=null;refreshInstallState();
    try{await prompt.prompt();const choice=await prompt.userChoice;if(choice?.outcome==='accepted')document.querySelectorAll('[data-at-install-message]').forEach(el=>{el.textContent='Installation requested. Look for Aprann Tech on your home screen.';el.hidden=false;});}
    catch{showInstallHelp();}
  }));
  refreshInstallState();

  // Public-only offline access. No account API or payment route is handled by sw.js.
  const offlineEls=()=>document.querySelectorAll('[data-at-offline]');
  if('serviceWorker' in navigator&&window.isSecureContext){
    navigator.serviceWorker.register('/sw.js',{scope:'/'}).then(()=>{
      navigator.serviceWorker.ready.then(reg=>{
        if(reg.active)offlineEls().forEach(el=>{el.textContent='Free activities ready for offline practice.';el.hidden=false;});
      });
    }).catch(()=>{offlineEls().forEach(el=>{el.textContent='Offline practice is not available in this browser yet.';el.hidden=false;});});
  }

  // Mobile dock delegates to the original sidebar controls, so existing membership
  // and role checks remain authoritative. The public site remains unaffected.
  const app=document.getElementById('app'),side=app?.querySelector('.side'),dock=app?.querySelector('.at-mobile-dock');
  if(!app||!side||!dock)return;
  const menu=dock.querySelector('[data-at-menu]'),shade=app.querySelector('.at-menu-shade');
  const screen=window.matchMedia('(max-width:800px)');
  const targets=Array.from(side.querySelectorAll('[data-at-destination]'));
  const dockLinks=Array.from(dock.querySelectorAll('[data-at-target]'));
  app.classList.add('at-mobile-enhanced');
  function visibleApp(){return getComputedStyle(app).display!=='none';}
  function closeMenu(focus=false){
    app.classList.remove('at-menu-open');
    document.body.classList.remove('at-menu-visible');
    menu.setAttribute('aria-expanded','false');
    if(focus&&screen.matches&&visibleApp())menu.focus();
  }
  function sync(){
    const isOpen=visibleApp();
    document.body.classList.toggle('at-dashboard-open',isOpen);
    if(!isOpen||!screen.matches)closeMenu();
    const active=targets.find(btn=>btn.classList.contains('active'));
    const dest=active?.dataset.atDestination;
    let matched=false;
    dockLinks.forEach(btn=>{
      const current=btn.dataset.atTarget===dest;
      if(current){btn.setAttribute('aria-current','page');matched=true;}else btn.removeAttribute('aria-current');
    });
    if(dest&&!matched)menu.setAttribute('aria-current','page');else menu.removeAttribute('aria-current');
  }
  function navigate(dest){
    const target=targets.find(btn=>btn.dataset.atDestination===dest);
    // Do not invoke hidden admin controls or recreate any membership checks.
    if(!target||target.classList.contains('hidden')||target.disabled)return;
    closeMenu();target.click();
    if(screen.matches)window.scrollTo({top:0,behavior:'instant'});
  }
  dockLinks.forEach(btn=>btn.addEventListener('click',()=>navigate(btn.dataset.atTarget)));
  document.querySelectorAll('[data-at-go]').forEach(btn=>btn.addEventListener('click',()=>navigate(btn.dataset.atGo)));
  menu.addEventListener('click',()=>{
    if(app.classList.contains('at-menu-open')){closeMenu(true);return;}
    app.classList.add('at-menu-open');
    document.body.classList.add('at-menu-visible');
    menu.setAttribute('aria-expanded','true');
    const first=targets.find(btn=>!btn.classList.contains('hidden')&&!btn.disabled);first?.focus();
  });
  shade?.addEventListener('click',()=>closeMenu(true));
  side.addEventListener('click',e=>{if(e.target.closest('button'))closeMenu();});
  document.addEventListener('keydown',e=>{if(e.key==='Escape'&&app.classList.contains('at-menu-open')){e.preventDefault();closeMenu(true);}});
  const observer=new MutationObserver(sync);
  observer.observe(app,{attributes:true,attributeFilter:['style','hidden']});
  observer.observe(side,{attributes:true,subtree:true,attributeFilter:['class']});
  if(screen.addEventListener)screen.addEventListener('change',sync);else if(screen.addListener)screen.addListener(sync);
  sync();
})();
