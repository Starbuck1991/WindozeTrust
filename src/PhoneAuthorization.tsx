import { useEffect, useRef } from "react";
import { Smartphone } from "lucide-react";

export type PhoneAction = "usb"|"install"|"capture_start"|"capture_stop";

const instructions:Record<PhoneAction,string>={
  usb:"Desbloquea el teléfono y acepta la autorización de depuración USB.",
  install:"Desbloquea el teléfono y confirma la instalación de PCAPdroid si aparece una solicitud.",
  capture_start:"Desbloquea el teléfono y autoriza el inicio de la captura y la conexión VPN. Acepta las solicitudes que aparezcan.",
  capture_stop:"Confirma en el teléfono la detención de la captura de red."
};

export function PhoneAuthorization({action,cancelling,onCancel}:{action:PhoneAction|null;cancelling:boolean;onCancel:()=>void}){
  const dialog=useRef<HTMLDialogElement>(null);
  useEffect(()=>{
    const element=dialog.current;
    if(!element)return;
    if(action&&!element.open)element.showModal();
    else if(!action&&element.open)element.close();
  },[action]);
  return <dialog ref={dialog} className="phone-dialog" aria-labelledby="phone-dialog-title" aria-describedby="phone-dialog-description" onCancel={e=>e.preventDefault()}>
    {action&&<>
      <div className="phone-dialog-icon"><Smartphone size={32}/></div>
      <h2 id="phone-dialog-title">Se requiere autorización en el teléfono</h2>
      <p id="phone-dialog-description">{instructions[action]}</p>
      <div className="phone-waiting" role="status"><span className="phone-spinner" aria-hidden="true"/>{cancelling?"Cancelando…":"Esperando autorización…"}</div>
      <p className="muted">{cancelling?"Si hay una solicitud pendiente, cancélala en el teléfono.":"Este aviso se cerrará automáticamente cuando termine esta operación."}</p>
      <button disabled={cancelling} onClick={onCancel}>{action==="usb"?"Cancelar detección":"Cancelar auditoría"}</button>
    </>}
  </dialog>;
}
