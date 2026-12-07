function receiptEvents(prior,next,known){
 const before=new Map(prior.entries.map(e=>[String(e.id),e]));
 const after=new Map(next.entries.map(e=>[String(e.id),e]));
 if(before.size!==prior.entries.length||after.size!==next.entries.length)throw Error("Identificador de recebimento duplicado");
 const events=[];
 const stable=x=>JSON.stringify(x,(_,v)=>v&&typeof v==="object"&&!Array.isArray(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
 const ids=new Set();
 for(const e of next.entries){
  const old=before.get(String(e.id));
  if(old){if(stable(old)!==stable(e))throw Error("Recebimentos existentes não podem ser editados");continue;}
  const id=e.financeId;
  const value=e.value;
  const date=String(e.date||"");
  const client=String(e.client||"").trim(),method=String(e.method||"").trim();
  const d=new Date(date+"T12:00:00.000Z");
  if(e.financeSync!==true||typeof id!=="string"||!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(id)||ids.has(id)||known.has(id)||prior.entries.some(x=>x.financeId===id)||!Number.isFinite(value)||value<=0||value>100000000||Math.abs(value*100-Math.round(value*100))>.001||!/^\d{4}-\d{2}-\d{2}$/.test(date)||!Number.isFinite(d.getTime())||d.toISOString().slice(0,10)!==date||!client||client.length>160||method.length>60)throw Error("Novo recebimento inválido ou duplicado");
  ids.add(id);events.push({action:"received",id,client,value,date,method});
 }
 for(const e of prior.entries)if(!after.has(String(e.id))){
  if(!e.financeId||known.get(e.financeId)!=="received")throw Error("Recebimento histórico bloqueado para conciliação");
  events.push({action:"canceled",id:e.financeId});
 }
 if(events.length>30)throw Error("Muitas alterações financeiras de uma vez");
 return events;
}
module.exports={receiptEvents};
