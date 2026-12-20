"use strict";
const byId=id=>document.getElementById(id);
const buttons=Array.from(document.querySelectorAll("button[data-run]"));
let ticket=null;
function reset(){
    ticket=null;
    byId("approval").hidden=true;
    byId("confirm").checked=false;
    byId("install").disabled=true;
}
byId("engine").onchange=()=>{
    reset();
    const mode=byId("engine").value,awg=mode==="awg";
    byId("wire").hidden=mode==="rtc";
    byId("meeting").hidden=mode!=="rtc";
    byId("port").value=awg?51821:51820;
    byId("subnet").value=awg?"10.78.0.0/24":"10.77.0.0/24";
    byId("room").value=byId("vpass").value="";
    document.querySelector("#server output").textContent="";
};
for(const id of ["room","subnet","port"]) byId(id).oninput=reset;
byId("confirm").onchange=()=>byId("install").disabled=!(ticket&&byId("confirm").checked);
window.addEventListener("pagehide",()=>{
    document.querySelectorAll("input[type=password]").forEach(f=>f.value="");
    reset();
});
async function run(button){
    const task=button.dataset.run;
    const out=button.closest("section").querySelector("output");
    const body={};
    if(task==="xray"||task==="pc-xray"){
        body.secret=byId("url").value.trim();
        byId("url").value="";
        if(!body.secret){
            out.textContent="Вставьте ссылку в поле подписки Xray.";
            out.dataset.error="true";
            return;
        }
    }
    if(["review","install","status","counters"].includes(task)){
        body.engine=byId("engine").value;
        body.secret=byId("vpass").value;
        byId("vpass").value="";
        if(task==="review"){
            body.port=Number(byId("port").value);
            body.subnet=byId("subnet").value;
            body.room=byId("room").value.trim();
            byId("room").value="";
        }
        if(task==="install"){
            body.ticket=ticket;
            body.confirm=byId("confirm").checked;
        }
    }
    if(button.closest("#server")) reset();
    buttons.forEach(b=>b.disabled=true);
    document.querySelectorAll("#server input,#server select").forEach(f=>f.disabled=true);
    out.dataset.error="false";
    out.textContent=task==="install"?"Установка по SSH. Дождитесь подтверждения состояния службы…":
        task==="pc-copy"?"Передача ZIP по SSH и проверка SHA-256…":"Выполняется проверка…";
    try{
        const response=await fetch("/run/"+task,{method:"POST",cache:"no-store",credentials:"omit",
            headers:{"Content-Type":"application/json","X-Lab":document.querySelector('meta[name=lab]').content},
            body:JSON.stringify(body)});
        if(!response.ok) throw Error();
        const result=await response.json();
        out.textContent=result.text;
        out.dataset.error=String(!result.ok);
        if(task==="review"&&result.ok&&result.ticket){
            ticket=result.ticket;
            byId("approval").hidden=false;
        }
    }catch{
        out.textContent=task==="install"?"Нет подтверждения установки. Проверьте статус службы.":"Нет ответа от стенда. Проверьте, запущен ли он.";
        out.dataset.error="true";
    }finally{
        buttons.forEach(b=>b.disabled=b.id==="install");
        document.querySelectorAll("#server input,#server select").forEach(f=>f.disabled=false);
    }
}
buttons.forEach(b=>b.onclick=()=>run(b));
