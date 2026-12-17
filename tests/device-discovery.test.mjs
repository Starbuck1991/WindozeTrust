import test from "node:test";
import assert from "node:assert/strict";
import {selectDevice,needsUsbAuthorization,discoverDevices,reconcileDeviceSelection,sameDeviceList} from "../src/deviceDiscovery.ts";
const authorized={serial:"a",state:"device",model:"Phone"};
const unauthorized={serial:"a",state:"unauthorized",model:""};
const second={serial:"b",state:"device",model:"Other"};

test("select authorized device, retain previous authorized selection",()=>{
  assert.equal(selectDevice([unauthorized,second]),"b");
  assert.equal(selectDevice([authorized,second],"b"),"b");
  assert.equal(selectDevice([unauthorized]),"");
  assert.equal(needsUsbAuthorization([unauthorized,second]),false);
});
function fixture(responses,timeoutMs=90000){
  let n=0,now=0,cancelled=false;
  const notices=[],lists=[];
  const opts={list:async()=>responses[Math.min(n++,responses.length-1)],
    onDevices:d=>lists.push(d),onWaiting:v=>notices.push(v),
    cancelled:()=>cancelled,sleep:async ms=>{now+=ms;},now:()=>now,timeoutMs};
  return {opts,notices,lists,calls:()=>n,cancel:()=>{cancelled=true;}};
}
test("initially authorized, no polling or modal",async()=>{
  const f=fixture([[authorized]]);
  assert.equal(await discoverDevices(f.opts),"done");
  assert.equal(f.calls(),1);
  assert.ok(f.notices.every(v=>!v));
});
test("wait for USB approval and dismiss automatically",async()=>{
  const f=fixture([[unauthorized],[unauthorized],[authorized]]);
  assert.equal(await discoverDevices(f.opts),"done");
  assert.deepEqual(f.notices,[true,true,false,false]);
  assert.equal(selectDevice(f.lists.at(-1)),"a");
});
test("timeout and cancellation clear the notice",async()=>{
  const f=fixture([[unauthorized]],2000);
  assert.equal(await discoverDevices(f.opts),"timeout");
  assert.equal(f.notices.at(-1),false);
  const c=fixture([[unauthorized]]);
  c.opts.sleep=async()=>c.cancel();
  assert.equal(await discoverDevices(c.opts),"cancelled");
  assert.equal(c.calls(),1);
  assert.equal(c.notices.at(-1),false);
});
test("ADB failure clears the notice",async()=>{
  const f=fixture([[unauthorized]]);
  f.opts.sleep=async()=>{throw new Error("ADB failed");};
  await assert.rejects(discoverDevices(f.opts),/ADB failed/);
  assert.equal(f.notices.at(-1),false);
});

test("reconnection preserves a temporarily absent selection and avoids identical updates",()=>{
  assert.equal(reconcileDeviceSelection([],"a"),"a");
  assert.equal(reconcileDeviceSelection([unauthorized],"a"),"a");
  assert.equal(reconcileDeviceSelection([authorized],"a"),"a");
  assert.equal(reconcileDeviceSelection([second],"a"),"b");
  assert.equal(sameDeviceList([authorized],[{...authorized}]),true);
  assert.equal(sameDeviceList([authorized],[unauthorized]),false);
});
