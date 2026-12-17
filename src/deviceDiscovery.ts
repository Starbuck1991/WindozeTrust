export type Device = { serial: string; state: string; model: string };

export function selectDevice(devices:Device[],previous=""):string {
  const available=devices.filter(d=>d.state==="device");
  return available.find(d=>d.serial===previous)?.serial??available[0]?.serial??"";
}

// Preserve the identity of a temporarily unplugged device until another
// authorized transport actually becomes available.
export function reconcileDeviceSelection(devices:Device[],previous=""):string {
  return selectDevice(devices,previous)||previous;
}
export function sameDeviceList(a:Device[],b:Device[]):boolean {
  return a.length===b.length&&a.every((d,i)=>d.serial===b[i].serial&&d.state===b[i].state&&d.model===b[i].model);
}
export function needsUsbAuthorization(devices:Device[]):boolean {
  return !selectDevice(devices)&&devices.some(d=>d.state==="unauthorized");
}

type DiscoveryOptions = {
  list:()=>Promise<Device[]>;
  onDevices:(devices:Device[])=>void;
  onWaiting:(waiting:boolean)=>void;
  cancelled:()=>boolean;
  sleep:(ms:number)=>Promise<void>;
  now:()=>number;
  timeoutMs?:number;
};

// Poll only while USB authorization is actually pending, never during an audit.
export async function discoverDevices(options:DiscoveryOptions):Promise<"done"|"timeout"|"cancelled"> {
  let start:number|undefined;
  try {
    while(!options.cancelled()){
      const devices=await options.list();
      if(options.cancelled())return "cancelled";
      options.onDevices(devices);
      const waiting=needsUsbAuthorization(devices);
      options.onWaiting(waiting);
      if(!waiting)return "done";
      start??=options.now();
      if(options.now()-start>=(options.timeoutMs??90000))return "timeout";
      await options.sleep(1000);
    }
    return "cancelled";
  } finally {options.onWaiting(false);}
}
