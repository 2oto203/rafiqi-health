/* Recovery v1: a random 256-bit secret protects the existing data key.
 * Data keys stay non-extractable. No password or recovery secret is persisted.
 * AAD binds this envelope to this vault and verifier. */
function normalizeRecoveryKey(value){
  const compact=value.replace(/[\s-]/g,'').toUpperCase();
  if(!/^[0-9A-F]{64}$/.test(compact))throw Error('recovery-format');
  return compact;
}
function recoveryKeyBytes(value){return Uint8Array.from(normalizeRecoveryKey(value).match(/../g),s=>parseInt(s,16))}
function generateRecoveryKey(){const bytes=crypto.getRandomValues(new Uint8Array(32));try{return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('').toUpperCase().match(/.{8}/g).join('-')}finally{bytes.fill(0)}}
function validateRecoveryEnvelope(r){
  if(!r||r.version!==1||typeof r.iv!=='string'||base64ToBytes(r.iv).length!==12||typeof r.ciphertext!=='string'||r.ciphertext.length>100||base64ToBytes(r.ciphertext).length!==48)throw Error('recovery-config');
  return {version:1,iv:r.iv,ciphertext:r.ciphertext};
}
function recoveryAAD(config){return new TextEncoder().encode(JSON.stringify(['sijilli-recovery-v1',config.salt,config.ivVerifier,config.verifier]))}
async function importRecoverySecret(secret){const bytes=recoveryKeyBytes(secret);try{return await crypto.subtle.importKey('raw',bytes,{name:'AES-GCM'},false,['encrypt','decrypt'])}finally{bytes.fill(0)}}
async function credentialDataBytes(config,credential,method='password'){
  if(method==='recovery'){
    const envelope=validateRecoveryEnvelope(config.recovery),key=await importRecoverySecret(credential);
    return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:base64ToBytes(envelope.iv),additionalData:recoveryAAD(config)},key,base64ToBytes(envelope.ciphertext)));
  }
  if(method!=='password')throw Error('method');
  const material=await crypto.subtle.importKey('raw',new TextEncoder().encode(credential),'PBKDF2',false,['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt:base64ToBytes(config.salt),iterations:310000,hash:'SHA-256'},material,256));
}
async function verifiedDataKey(config,raw){
  if(raw.length!==32)throw Error('key-size');
  const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
  const check=await decryptVaultBytes(base64ToBytes(config.verifier),config.ivVerifier,key);
  if(new TextDecoder().decode(check)!=='sijilli-vault-check-v1')throw Error('credential');
  return key;
}
async function unlockVaultCredential(config,credential,method='password'){
  const raw=await credentialDataBytes(config,credential,method);
  try{return await verifiedDataKey(config,raw)}finally{raw.fill(0)}
}
async function createRecoveryEnvelope(config,credential,method,secret){
  const raw=await credentialDataBytes(config,credential,method);
  try{
    await verifiedDataKey(config,raw);
    const key=await importRecoverySecret(secret),iv=crypto.getRandomValues(new Uint8Array(12));
    const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:recoveryAAD(config)},key,raw);
    return {version:1,iv:bytesToBase64(iv),ciphertext:bytesToBase64(encrypted)};
  }finally{raw.fill(0)}
}
