import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';

// Execute the actual App event handlers with in-memory state setters. No copied cleanup implementation.
const source = readFileSync(new URL('../webapp/src/App.tsx', import.meta.url), 'utf8');
const ast = ts.createSourceFile('App.tsx', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
const names = new Set(['clearAuthFormState', 'finalizeLogin', 'logoutNow', 'lockCurrentSession', 'handleLogin', 'beginAuthAttempt', 'dropStaleAuthAttempt']);
const declarations: string[] = [];
function visit(node: ts.Node) {
  if (ts.isFunctionDeclaration(node) && node.name && names.has(node.name.text)) declarations.push(node.getText(ast));
  ts.forEachChild(node, visit);
}
visit(ast);
const code = ts.transpileModule(declarations.join(String.fromCharCode(10)), { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
function app() {
  const state: Record<string, any> = { loginValues: {email: 'user@example.test', password: 'test-password'},
    registerValues: {name:'User',email:'user@example.test',password:'test-password',password2:'test-password',passwordHint:'hint',inviteCode:'invite'},
    recoverValues: {email:'user@example.test',password:'test-password',recoveryCode:'code'},
    unlockPassword:'test-password',passkeyPassword:'test-password',disableTotpPassword:'test-password',totpCode:'123456',
    pendingPasskeyPassword:{token:'test'},pendingTotp:{masterKey:'test'},pendingTotpMode:'login',
    phase:'app',profile:{email:'user@example.test'},session:{accessToken:'test-token',symEncKey:'test-key'},
    loginHintState:{email:'user@example.test',loading:true,hint:'hint'},disableTotpOpen:true };
  const context: any = { ...state, IS_DEMO_MODE:false, pendingAuthAction:null, defaultKdfIterations:600000,
    sessionRef:{current:state.session},pendingRemoteLockRef:{current:null},getLockGeneration:()=>state.lockGeneration||0,isLockGenerationCurrent:(g:number)=>g===(state.lockGeneration||0),bumpLockGeneration:()=>{state.lockGeneration=(state.lockGeneration||0)+1},loginEmailRef:{current:state.loginValues.email},loginHintRequestSeqRef:{current:1},
location:'/login',
    revokeCurrentSession:async()=>{},clearProfileSnapshot:()=>{},clearOfflineUnlockRecord:()=>{},clearRememberTwoFactorToken:()=>{state.rememberTokenCleared=true},clearPasswordSecurityCache:()=>{},clearCachedInviteCode:()=>{state.inviteCacheCleared=true},clearCopiedClipboardNow:()=>{state.clipboardCleared=true},
    stripProfileSecrets:(value:any)=>value,navigate:(value:string)=>{state.path=value},pushToast:()=>{},t:(value:string)=>value,
    broadcastLockSync:(action:string)=>{(state.lockBroadcasts??=[]).push(action)},terminateVaultWorker:()=>{state.vaultWorkerTerminated=true},terminateKdfWorker:()=>{state.kdfWorkerTerminated=true},safeLocalStorageRemove:(key:string)=>{(state.localStorageRemoved??=[]).push(key)},LAST_ACTIVITY_STORAGE_KEY:'last-activity',clearBackupAndGeneratorCaches:()=>{state.backupCachesCleared=true},clearWebsiteIconCache:()=>{state.iconCacheCleared=true},clearRepairScanCache:()=>{state.repairScanCleared=true},clearToasts:()=>{state.toastsCleared=true},clearRotatedRecoveryCode:()=>{state.rotatedRecoveryCleared=true},vaultCacheKey:'user@example.test',invalidateVaultCoreSyncSnapshot:async(key:string)=>{(state.invalidatedSnapshots??=[]).push(key)},queryClient:{clear:()=>{state.queryCacheCleared=true},setQueryData:()=>{}},
    performPasswordLogin:async()=>({kind:'totp',pendingTotp:{passwordHash:'derived-only'}}) };
  for (const name of ['LoginValues','RegisterValues','RecoverValues','UnlockPassword','PasskeyPassword','DisableTotpPassword','TotpCode',
    'PendingPasskeyPassword','PendingTotp','PendingTotpMode','LoginHintState','DisableTotpOpen','DisableTotpStepUpCode','Confirm','Session','Profile','UnlockPreparing',
    'LockedSessionRefreshError','Phase','InviteCodeFromUrl','DecryptedFolders','DecryptedCiphers','DecryptedSends','CachedVaultCore','RememberDevice','PendingAuthAction']) {
    const key=name[0].toLowerCase()+name.slice(1);
    context['set'+name]=(value:any)=>{state[key]=typeof value==='function'?value(state[key]):value;if(key==='session')context.sessionRef.current=state[key];};
  }
  vm.createContext(context);vm.runInContext(code,context);
  return {state,context};
}
function cleared(state:Record<string,any>) {
  assert.equal(state.loginValues.email,'','login email must be cleared');
  assert.equal(state.loginValues.password,'','login password must be cleared');
  for(const key of ['unlockPassword','passkeyPassword','disableTotpPassword','totpCode'])assert.equal(state[key],'',key+' must be cleared');
  for(const key of ['password','password2'])assert.equal(state.registerValues[key],'','registration secret must be cleared');
  assert.equal(state.recoverValues.password,'');assert.equal(state.recoverValues.recoveryCode,'');
  assert.equal(state.pendingPasskeyPassword,null);assert.equal(state.pendingTotp,null);
}
test('logout clears previously entered credentials and remembered 2FA before returning to login',()=>{const {state,context}=app();context.logoutNow();cleared(state);assert.equal(state.rememberTokenCleared,true);assert.equal(state.session,null);assert.equal(state.phase,'login');assert.equal(state.path,'/login');assert.deepEqual(state.lockBroadcasts,['logout']);assert.equal(state.queryCacheCleared,true);assert.equal(state.decryptedCiphers.length,0);assert.equal(state.lockGeneration,1);assert.equal(state.vaultWorkerTerminated,true);});
test('successful login releases plaintext form credentials',async()=>{const {state,context}=app();await context.finalizeLogin({session:state.session,profile:state.profile,profilePromise:Promise.resolve(state.profile)});cleared(state);assert.equal(state.phase,'app');});
test('locking clears hidden credentials while keeping the account session',()=>{const {state,context}=app();context.lockCurrentSession();cleared(state);assert.ok(state.session);assert.equal(state.phase,'locked');assert.equal(state.session.symEncKey,undefined);assert.deepEqual(state.lockBroadcasts,['lock']);assert.equal(state.queryCacheCleared,true);assert.equal(state.cachedVaultCore,null);assert.equal(state.lockGeneration,1);assert.equal(state.vaultWorkerTerminated,true);});
test('two-factor challenge retains only derived credentials and requires opt-in to remember',async()=>{const {state,context}=app();await context.handleLogin();assert.equal(state.loginValues.password,'');assert.equal(state.pendingTotp.passwordHash,'derived-only');assert.equal(state.pendingTotpMode,'login');assert.equal(state.rememberDevice,false);});

