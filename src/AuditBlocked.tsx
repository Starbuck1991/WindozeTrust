import { useEffect, useRef } from "react";
import { AlertTriangle } from "lucide-react";
export type Blocker={domain:string;stage:string;title:string;detail:string};
export function AuditBlocked({blocker,onClose,onRetry,onContinue}:{blocker:Blocker|null;onClose:()=>void;onRetry:()=>void;onContinue:()=>void}){
  const dialog=useRef<HTMLDialogElement>(null);
  useEffect(()=>{
    const d=dialog.current;if(!d)return;
    if(blocker&&!d.open)d.showModal();
    else if(!blocker&&d.open)d.close();
  },[blocker]);
  return <dialog ref={dialog} className="phone-dialog audit-blocked" aria-labelledby="audit-block-title" onCancel={e=>{e.preventDefault();onClose();}}>
    {blocker&&<>
      <div className="phone-dialog-icon"><AlertTriangle size={32}/></div>
      <h2 id="audit-block-title">Auditoría interrumpida</h2>
      <strong>{blocker.title}</strong>
      <p className="block-detail">{blocker.detail}</p>
      <p className="muted">No se puede obtener un índice de seguridad válido. Los resultados disponibles se conservan; las comprobaciones que puedan haber cambiado se volverán a realizar.</p>
      <button className="primary" onClick={onRetry}>Reintentar</button>
      <button onClick={onClose}>Ver informe parcial</button>
      {blocker.stage!=="transport"&&<button onClick={onContinue}>Continuar sin exigir un índice</button>}
    </>}
  </dialog>;
}
