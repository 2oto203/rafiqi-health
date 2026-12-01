let pendingRecovery=null,recoveryBusy=false,recoveryRequest=0;
const recoveryEl=id=>document.getElementById(id);
function clearRecoverySetup(){
  recoveryRequest++;pendingRecovery=null;
  if(!recoveryEl('recoveryForm'))return;
  recoveryEl('recoveryForm').reset();recoveryEl('recoverySecret').value='';
  recoveryEl('recoveryGenerated').hidden=true;recoveryEl('recoveryMessage').textContent='';
  recoveryEl('recoveryBackdrop').classList.remove('show');
}
function updateRecoveryUi(){
  const button=recoveryEl('recoverySetup');if(!button)return;
  button.disabled=!vaultKey;button.textContent=vaultConfig?.recovery?'استبدال مفتاح الاسترداد':'إنشاء مفتاح استرداد';
  recoveryEl('recoveryStatus').textContent=vaultConfig?.recovery?'مفتاح الاسترداد مفعّل. احتفظ به خارج التطبيق، وصدّر نسخة شاملة بعد كل تغيير للمفتاح.':'مفتاح الاسترداد غير مفعّل. افتح الخزنة ثم أنشئه قبل الحاجة إليه.';
}
recoveryEl('recoverySetup').addEventListener('click',()=>{
  if(!vaultKey)return;clearRecoverySetup();recoveryEl('recoveryBackdrop').classList.add('show');
  recoveryEl('recoveryMethod').querySelector('[value="recovery"]').disabled=!vaultConfig?.recovery;
  recoveryEl('recoveryCredential').focus();
});
recoveryEl('recoveryCancel').addEventListener('click',clearRecoverySetup);
recoveryEl('recoveryBackdrop').addEventListener('click',e=>{if(e.target===e.currentTarget)clearRecoverySetup()});
document.addEventListener('keydown',e=>{if(e.key==='Escape')clearRecoverySetup()});
recoveryEl('recoveryGenerate').addEventListener('click',async()=>{
  if(recoveryBusy||!vaultKey)return;
  const credential=recoveryEl('recoveryCredential').value,method=recoveryEl('recoveryMethod').value;
  if(!credential){recoveryEl('recoveryCredential').reportValidity();return}
  recoveryBusy=true;recoveryEl('recoveryGenerate').disabled=true;
  const session=recordSession,config=vaultConfig,key=vaultKey,request=++recoveryRequest;
  pendingRecovery=null;recoveryEl('recoveryGenerated').hidden=true;recoveryEl('recoverySecret').value='';
  try{
    const secret=generateRecoveryKey(),envelope=await createRecoveryEnvelope(config,credential,method,secret);
    if(request!==recoveryRequest||session!==recordSession||vaultKey!==key||vaultConfig!==config)throw Error('locked');
    pendingRecovery={secret,envelope,session,config,key};
    recoveryEl('recoverySecret').value=secret;recoveryEl('recoveryConfirm').value='';
    recoveryEl('recoveryGenerated').hidden=false;
    recoveryEl('recoveryMessage').textContent='لم يُفعّل بعد. احفظه خارج التطبيق ثم أعد إدخاله أدناه.';
  }catch{if(session===recordSession)recoveryEl('recoveryMessage').textContent='تعذر التأكيد. تحقق من العبارة أو المفتاح الحالي؛ لم تتغير الخزنة.'}
  finally{recoveryEl('recoveryCredential').value='';recoveryBusy=false;recoveryEl('recoveryGenerate').disabled=false}
});
// One IndexedDB transaction compares and changes only the vault configuration.
// It never replaces records or attachment stores; concurrent rotations fail closed.
function commitRecoveryConfig(expected,next){return new Promise((resolve,reject)=>{
  const tx=vaultDb.transaction(VAULT_SETTINGS,'readwrite'),store=tx.objectStore(VAULT_SETTINGS),request=store.get('config');
  tx.oncomplete=resolve;tx.onabort=()=>reject(tx.error||Error('changed'));tx.onerror=()=>{};
  request.onsuccess=()=>{if(JSON.stringify(request.result)!==JSON.stringify(expected)){tx.abort();return}store.put(next)};
});}
recoveryEl('recoveryForm').addEventListener('submit',async e=>{
  e.preventDefault();if(recoveryBusy||!pendingRecovery)return;
  const pending=pendingRecovery;recoveryBusy=true;recoveryEl('recoveryActivate').disabled=true;
  try{
    if(normalizeRecoveryKey(recoveryEl('recoveryConfirm').value)!==normalizeRecoveryKey(pending.secret))throw Error('confirm');
    if(pending.session!==recordSession||pending.key!==vaultKey||pending.config!==vaultConfig)throw Error('locked');
    const next={...pending.config,recovery:pending.envelope};
    await unlockVaultCredential(next,pending.secret,'recovery');
    if(pending!==pendingRecovery||pending.session!==recordSession||pending.key!==vaultKey)throw Error('locked');
    await commitRecoveryConfig(pending.config,next);
    vaultConfig=next;
    try{localStorage.removeItem(BACKUP_EXPORT_MARKER);localStorage.setItem('sijilli-full-restore-revision',crypto.randomUUID())}catch{}
    clearRecoverySetup();setVaultUi();updateBackupFreshness();
    notify('فُعّل المفتاح. صدّر الآن نسخة شاملة محدثة. النسخ السابقة تحتفظ بمفاتيحها السابقة.');
  }catch{if(pending.session===recordSession)recoveryEl('recoveryMessage').textContent='لم يتم التفعيل. طابق المفتاح المحفوظ، وتأكد أن الخزنة لم تتغير في نافذة أخرى.'}
  finally{recoveryBusy=false;recoveryEl('recoveryActivate').disabled=false}
});
recoveryEl('vaultUnlockMethod').addEventListener('change',()=>{
  vaultPass.value='';vaultPass.autocomplete=recoveryEl('vaultUnlockMethod').value==='recovery'?'off':'current-password';
});
updateRecoveryUi();
initializeVault();
