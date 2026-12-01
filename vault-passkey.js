// The passkey wraps the current vault key. Its PRF output and the vault key stay in memory.
const VAULT_PASSKEY_SETTING = 'vault-passkey-v1';
const passkeyEl = id => document.getElementById(id);
let passkeyAvailable = false, vaultPasskey = null;
let passkeySetup = null, passkeyUnlock = null, passkeyTimer = null, passkeyRefresh = 0;

function passkeyAAD(config, envelope){
  return new TextEncoder().encode(JSON.stringify([
    VAULT_PASSKEY_SETTING, config.salt, config.ivVerifier, config.verifier,
    location.origin, envelope.credentialId, envelope.prfSalt
  ]));
}

async function importPasskeyPRF(credential){
  const result = credential.getClientExtensionResults().prf?.results?.first;
  if (!(result instanceof ArrayBuffer) || result.byteLength !== 32) throw Error('prf-unavailable');
  const bytes = new Uint8Array(result);
  try {
    return await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt','decrypt']);
  } finally {
    bytes.fill(0);
  }
}

function validateVaultPasskey(entry){
  if (!entry || entry.key !== VAULT_PASSKEY_SETTING ||
      typeof entry.credentialId !== 'string' || entry.credentialId.length > 1400 ||
      typeof entry.prfSalt !== 'string' || entry.prfSalt.length !== 44 ||
      typeof entry.iv !== 'string' || entry.iv.length !== 16 ||
      typeof entry.ciphertext !== 'string' || entry.ciphertext.length !== 64) throw Error('passkey-entry');
  const id = base64ToBytes(entry.credentialId);
  if (!id.length || id.length > 1023 || base64ToBytes(entry.prfSalt).length !== 32 ||
      base64ToBytes(entry.iv).length !== 12 || base64ToBytes(entry.ciphertext).length !== 48) throw Error('passkey-entry');
  return entry;
}

async function wrapPasskeyVaultKey(config, entry, raw, credential){
  const wrappingKey = await importPasskeyPRF(credential);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({
    name:'AES-GCM', iv, additionalData:passkeyAAD(config, entry)
  }, wrappingKey, raw);
  return validateVaultPasskey({...entry, iv:bytesToBase64(iv), ciphertext:bytesToBase64(ciphertext)});
}

function verifyPasskeyAssertion(entry, credential){
  if (bytesToBase64(credential.rawId) !== entry.credentialId) throw Error('passkey-id');
  const authData = new Uint8Array(credential.response.authenticatorData);
  if (authData.length < 37 || !(authData[32] & 4)) throw Error('passkey-verification');
}

async function unlockPasskeyVaultKey(config, entry, credential){
  validateVaultPasskey(entry);
  verifyPasskeyAssertion(entry,credential);
  const wrappingKey = await importPasskeyPRF(credential);
  const raw = new Uint8Array(await crypto.subtle.decrypt({
    name:'AES-GCM', iv:base64ToBytes(entry.iv), additionalData:passkeyAAD(config, entry)
  }, wrappingKey, base64ToBytes(entry.ciphertext)));
  try {
    return await verifiedDataKey(config, raw);
  } finally {
    raw.fill(0);
  }
}

function requestVaultPasskey(entry, signal){
  return navigator.credentials.get({signal, publicKey:{
    challenge:crypto.getRandomValues(new Uint8Array(32)),
    allowCredentials:[{type:'public-key', id:base64ToBytes(entry.credentialId), transports:['internal']}],
    userVerification:'required',
    timeout:60000,
    extensions:{prf:{eval:{first:base64ToBytes(entry.prfSalt)}}}
  }});
}

function updatePasskeyControls(){
  const button = passkeyEl('unlockWithPasskey');
  button.hidden = !passkeyAvailable || !vaultConfig || !vaultPasskey;
  button.disabled = !gateStorageReady || !!passkeyUnlock;
  const setup = passkeyEl('passkeySetup');
  setup.hidden = !passkeyAvailable || !!vaultPasskey;
  setup.disabled = !vaultKey;
  const remove = passkeyEl('passkeyRemove');
  remove.hidden = !vaultPasskey;
  remove.disabled = !vaultKey || remove.dataset.busy === 'true';
  passkeyEl('passkeyStatus').textContent = vaultPasskey ?
    'مفتاح المرور مفعّل لهذه الخزنة في هذا المتصفح.' :
    passkeyAvailable ? 'يمكنك تفعيل فتح الخزنة بمفتاح مرور بعد إدخال عبارة المرور.' :
    'فتح الخزنة بمفتاح المرور غير متاح في هذا المتصفح أو الجهاز.';
}

async function refreshVaultPasskey(){
  const request = ++passkeyRefresh;
  try {
    const stored = await vaultGet(VAULT_SETTINGS, VAULT_PASSKEY_SETTING);
    if (request === passkeyRefresh) vaultPasskey = stored ? validateVaultPasskey(stored) : null;
  } catch {
    if (request === passkeyRefresh) vaultPasskey = null;
  }
  updatePasskeyControls();
}

function commitVaultPasskey(config, expected, next, allowed){
  return new Promise((resolve,reject)=>{
    const tx = vaultDb.transaction(VAULT_SETTINGS,'readwrite');
    const store = tx.objectStore(VAULT_SETTINGS);
    const configRequest = store.get('config'), passkeyRequest = store.get(VAULT_PASSKEY_SETTING);
    tx.oncomplete = resolve;
    tx.onabort = () => reject(tx.error || Error('passkey-changed'));
    passkeyRequest.onsuccess = () => {
      if (!allowed() || JSON.stringify(configRequest.result) !== JSON.stringify(config) ||
          JSON.stringify(passkeyRequest.result ?? null) !== JSON.stringify(expected)) {
        tx.abort();
        return;
      }
      if (next) store.put(next);
      else store.delete(VAULT_PASSKEY_SETTING);
    };
  });
}

function cancelPasskeyUnlock(){
  passkeyUnlock?.abort();
  passkeyUnlock = null;
  updatePasskeyControls();
}

function clearPasskeySetup(){
  const previous = passkeySetup;
  passkeySetup = null;
  if (previous){
    previous.controller.abort();
    previous.raw?.fill(0);
  }
  clearTimeout(passkeyTimer);
  passkeyEl('passkeyConfirmForm').reset();
  passkeyEl('passkeyConfirmForm').hidden = false;
  passkeyEl('passkeyConfirm').disabled = false;
  passkeyEl('passkeyCreate').hidden = true;
  passkeyEl('passkeyVerify').hidden = true;
  passkeyEl('passkeyMessage').textContent = '';
  passkeyEl('passkeyBackdrop').classList.remove('show');
}

function passkeySetupIsCurrent(setup){
  return setup === passkeySetup && recordSession === setup.session && vaultKey === setup.key;
}

passkeyEl('passkeySetup').addEventListener('click',()=>{
  if (!vaultKey || !passkeyAvailable || vaultPasskey) return;
  clearPasskeySetup();
  passkeySetup = {controller:new AbortController(), config:vaultConfig, session:recordSession, key:vaultKey};
  passkeyTimer = setTimeout(clearPasskeySetup,120000);
  passkeyEl('passkeyBackdrop').classList.add('show');
  passkeyEl('passkeyPassword').focus();
});
passkeyEl('passkeyCancel').addEventListener('click',clearPasskeySetup);
passkeyEl('passkeyBackdrop').addEventListener('click',event=>{
  if (event.target === event.currentTarget) clearPasskeySetup();
});
document.addEventListener('keydown',event=>{
  if (event.key === 'Escape' && passkeySetup) clearPasskeySetup();
});

passkeyEl('passkeyConfirmForm').addEventListener('submit',async event=>{
  event.preventDefault();
  const setup = passkeySetup, button = passkeyEl('passkeyConfirm');
  if (!setup || button.disabled) return;
  const input = passkeyEl('passkeyPassword'), password = input.value;
  input.value = '';
  button.disabled = true;
  let raw;
  try {
    raw = await credentialDataBytes(setup.config,password);
    await verifiedDataKey(setup.config,raw);
    if (!passkeySetupIsCurrent(setup)) return;
    setup.raw = raw;
    raw = null;
    passkeyEl('passkeyConfirmForm').hidden = true;
    passkeyEl('passkeyCreate').hidden = false;
    passkeyEl('passkeyCreate').disabled = false;
    passkeyEl('passkeyMessage').textContent = 'اضغط إنشاء مفتاح مرور وأكمل التحقق على جهازك.';
    passkeyEl('passkeyCreate').focus();
  } catch {
    if (passkeySetupIsCurrent(setup)) passkeyEl('passkeyMessage').textContent = 'تحقق من عبارة مرور الخزنة وحاول مرة أخرى.';
  } finally {
    raw?.fill(0);
    if (passkeySetupIsCurrent(setup)) button.disabled = false;
  }
});

passkeyEl('passkeyCreate').addEventListener('click',async()=>{
  const setup = passkeySetup, button = passkeyEl('passkeyCreate');
  if (!setup?.raw || button.disabled) return;
  button.disabled = true;
  const prfSalt = crypto.getRandomValues(new Uint8Array(32));
  try {
    const credential = await navigator.credentials.create({signal:setup.controller.signal, publicKey:{
      challenge:crypto.getRandomValues(new Uint8Array(32)),
      rp:{name:'رفيقي الصحي'},
      user:{id:crypto.getRandomValues(new Uint8Array(32)), name:'rafiqi-vault', displayName:'خزنة رفيقي الصحي'},
      pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],
      authenticatorSelection:{authenticatorAttachment:'platform',residentKey:'required',userVerification:'required'},
      timeout:60000,
      attestation:'none',
      extensions:{prf:{eval:{first:prfSalt}}}
    }});
    if (!passkeySetupIsCurrent(setup)) return;
    if (!credential?.rawId || !credential.getClientExtensionResults().prf?.enabled) throw Error('prf-unavailable');
    setup.entry = {key:VAULT_PASSKEY_SETTING, credentialId:bytesToBase64(credential.rawId), prfSalt:bytesToBase64(prfSalt)};
    button.hidden = true;
    passkeyEl('passkeyVerify').hidden = false;
    passkeyEl('passkeyVerify').disabled = false;
    passkeyEl('passkeyMessage').textContent = 'أكّد مفتاح المرور للتحقق من قدرته على فتح الخزنة.';
    passkeyEl('passkeyVerify').focus();
  } catch {
    if (!passkeySetupIsCurrent(setup)) return;
    clearPasskeySetup();
    notify('تعذر إنشاء مفتاح مرور يدعم تشفير الخزنة. استخدم عبارة المرور.');
  }
});

passkeyEl('passkeyVerify').addEventListener('click',async()=>{
  const setup = passkeySetup, button = passkeyEl('passkeyVerify');
  if (!setup?.entry || button.disabled) return;
  button.disabled = true;
  try {
    const credential = await requestVaultPasskey(setup.entry,setup.controller.signal);
    if (!passkeySetupIsCurrent(setup)) return;
    verifyPasskeyAssertion(setup.entry,credential);
    const envelope = await wrapPasskeyVaultKey(setup.config,setup.entry,setup.raw,credential);
    if (!passkeySetupIsCurrent(setup)) return;
    await commitVaultPasskey(setup.config,null,envelope,()=>passkeySetupIsCurrent(setup));
    await refreshVaultPasskey();
    if (passkeySetupIsCurrent(setup)){
      clearPasskeySetup();
      notify('تم تفعيل فتح الخزنة بمفتاح المرور.');
    }
  } catch {
    if (!passkeySetupIsCurrent(setup)) return;
    clearPasskeySetup();
    await refreshVaultPasskey();
    notify('تعذّر تفعيل مفتاح المرور. تظل عبارة المرور متاحة.');
  }
});

passkeyEl('passkeyRemove').addEventListener('click',async()=>{
  const entry = vaultPasskey, key = vaultKey, session = recordSession, config = vaultConfig;
  const button = passkeyEl('passkeyRemove');
  if (!key || !entry || button.disabled) return;
  button.dataset.busy = 'true';
  updatePasskeyControls();
  try {
    await commitVaultPasskey(config,entry,null,()=>vaultKey===key&&recordSession===session);
    notify('تم إيقاف فتح هذه الخزنة بمفتاح المرور.');
  } catch {
    notify('تعذر إيقاف مفتاح المرور. حاول مرة أخرى بعد فتح الخزنة.');
  } finally {
    delete button.dataset.busy;
    await refreshVaultPasskey();
  }
});

passkeyEl('unlockWithPasskey').addEventListener('click',async()=>{
  const entry = vaultPasskey, config = vaultConfig, session = recordSession;
  if (!config || !entry || vaultKey || passkeyUnlock || !gateStorageReady) return;
  const controller = new AbortController();
  passkeyUnlock = controller;
  updatePasskeyControls();
  let key;
  try {
    const credential = await requestVaultPasskey(entry,controller.signal);
    key = await unlockPasskeyVaultKey(config,entry,credential);
    const latest = await vaultGet(VAULT_SETTINGS,'config');
    const latestEntry = await vaultGet(VAULT_SETTINGS,VAULT_PASSKEY_SETTING);
    if (controller !== passkeyUnlock || session !== recordSession || vaultKey || document.hidden) return;
    if (JSON.stringify(latest) !== JSON.stringify(config) || JSON.stringify(latestEntry) !== JSON.stringify(entry)) throw Error('passkey-changed');
    vaultKey = key;
    await openRecordSession();
    setVaultUi();
    await refreshVaultFiles();
    if (vaultKey === key) notify('فُتحت الخزنة بمفتاح المرور.');
  } catch (error) {
    if (controller !== passkeyUnlock) return;
    if (key && vaultKey === key) lockRecordSession();
    if (error?.name !== 'AbortError') notify('تعذر فتح الخزنة بمفتاح المرور. يمكنك المحاولة مجددًا أو استخدام عبارة المرور.');
  } finally {
    if (controller === passkeyUnlock) passkeyUnlock = null;
    await refreshVaultPasskey();
  }
});

window.rafiqiPasskeys = {
  update:updatePasskeyControls, refresh:refreshVaultPasskey, cancelUnlock:cancelPasskeyUnlock,
  lock(){clearPasskeySetup();cancelPasskeyUnlock()}
};
if (window.isSecureContext && window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable &&
    navigator.credentials?.create && navigator.credentials?.get){
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().then(available=>{
    passkeyAvailable = available;
    updatePasskeyControls();
  }).catch(()=>{});
}
