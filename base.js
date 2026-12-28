/* Base del panel: pide la clave, descifra los datos en el navegador y dibuja. No hay que tocar este archivo.
   Los datos viajan y se guardan cifrados (AES-256-GCM); la clave nunca sale de este dispositivo. */
(function(){
  'use strict';
  var ITER=600000, GUARDA='al_panel_llave';
  var textos={},datos={},calculos={},dibujos={},alCambiar=[],version=0,pendiente=false,listo=false;
  function redibujar(){ if(!listo||pendiente) return; pendiente=true;
    requestAnimationFrame(function(){ pendiente=false; alCambiar.forEach(function(f){ try{f();}catch(e){console.error(e);} }); Object.keys(dibujos).forEach(correr); }); }
  function visible(el){ return !el.closest('[hidden]'); }
  function correr(nombre){ var fn=dibujos[nombre]; if(!fn) return;
    document.querySelectorAll('[data-draw="'+nombre+'"]').forEach(function(el){ if(!visible(el)) return; try{ fn(el); }catch(e){ console.error('dibujo '+nombre,e); } }); }
  var dash={
    colors:['var(--c0)','var(--c1)','var(--c2)','var(--c3)'],
    data:function(id){
      if(calculos[id]){ var c=calculos[id]; var ent=c.inputs.map(function(i){ return dash.data(i); });
        var malo=ent.find(function(e){ return e.status!=='ok'; });
        if(malo) return {status:malo.status,data:null};
        if(c.v!==version){ try{ c.valor=c.fn.apply(null,ent.map(function(e){ return e.data; })); c.err=null; }catch(e){ console.error('calculo '+id,e); c.err=e; } c.v=version; }
        return c.err?{status:'error',data:null}:{status:'ok',data:c.valor}; }
      if(!datos[id]){
        if(textos[id]==null){ datos[id]={status:listo?'error':'loading',data:[]}; }
        else { var t=textos[id]; if(t.charCodeAt(0)===0xFEFF) t=t.slice(1);
          datos[id]={status:'ok',data:d3.csvParse(t,function(r){ for(var k in r){ if(r[k]==='') r[k]=null; } return r; })}; textos[id]=''; }
      }
      return datos[id]; },
    calc:function(id,o){ calculos[id]={inputs:o.inputs||[],fn:o.fn,v:-1}; },
    draw:function(nombre,fn){ if(fn){ dibujos[nombre]=typeof fn==='function'?fn:function(el){ if(fn.update) fn.update(el,fn.mount&&fn.mount(el)); }; return; } if(listo) correr(nombre); },
    onData:function(fn){ alCambiar.push(fn); try{fn();}catch(e){console.error(e);} },
    setLink:function(id){ try{ history.replaceState(null,'','#'+id); }catch(e){} },
    params:function(){ return {}; }, setParams:function(){}, resetParams:function(){}, refresh:function(){}, loader:function(){}
  };
  window.dash=dash;
  window.claude={ use:function(nombre){ if(nombre!=='downloads') return Promise.resolve(null);
    return Promise.resolve({ save:function(p){ var b=p.data instanceof Blob?p.data:new Blob([p.data]); var u=URL.createObjectURL(b); var a=document.createElement('a'); a.href=u; a.download=p.filename; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function(){ URL.revokeObjectURL(u); },4000); return Promise.resolve({status:'saved'}); } }); } };

  /* ---- cifrado ---- */
  function b64(u){ var s=''; for(var i=0;i<u.length;i++) s+=String.fromCharCode(u[i]); return btoa(s); }
  function deb64(t){ var s=atob(t),u=new Uint8Array(s.length); for(var i=0;i<s.length;i++) u[i]=s.charCodeAt(i); return u; }
  function llaveDeClave(clave,sal){
    return crypto.subtle.importKey('raw',new TextEncoder().encode(clave.normalize('NFC').trim()),'PBKDF2',false,['deriveBits'])
      .then(function(k){ return crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:sal,iterations:ITER},k,256); })
      .then(function(b){ return new Uint8Array(b); }); }
  function descifrar(archivo,llave){
    var iv=archivo.slice(20,32),cuerpo=archivo.slice(32);
    return crypto.subtle.importKey('raw',llave,'AES-GCM',false,['decrypt'])
      .then(function(k){ return crypto.subtle.decrypt({name:'AES-GCM',iv:iv},k,cuerpo); })
      .then(function(claro){ return new Response(new Blob([claro]).stream().pipeThrough(new DecompressionStream('gzip'))).text(); })
      .then(function(t){ return JSON.parse(t); }); }
  function mostrar(paquete){
    textos=paquete.datos||{}; datos={}; version++;
    document.getElementById('al-puerta').hidden=true; document.getElementById('dash-root').hidden=false;
    listo=true; redibujar();
    var t; window.addEventListener('resize',function(){ clearTimeout(t); t=setTimeout(redibujar,200); }); }
  function guardada(sal){ try{ var g=JSON.parse(localStorage.getItem(GUARDA)||'null'); if(g&&g.sal===b64(sal)&&g.vence>Date.now()) return deb64(g.llave); }catch(e){} return null; }
  function olvidar(){ try{ localStorage.removeItem(GUARDA); }catch(e){} }

  dash.__abrir=function(){
    var estado=document.getElementById('al-estado'),error=document.getElementById('al-error'),form=document.getElementById('al-form'),boton=document.getElementById('al-entrar'),campo=document.getElementById('al-clave');
    var salir=document.getElementById('al-salir'); if(salir) salir.addEventListener('click',function(){ olvidar(); location.reload(); });
    if(!(window.crypto&&crypto.subtle&&window.DecompressionStream)){ estado.textContent='Este navegador es muy viejo para abrir el panel. Actualícelo o use Chrome, Edge o Safari recientes.'; form.querySelectorAll('input,button').forEach(function(x){ x.disabled=true; }); return; }
    boton.disabled=true; estado.textContent='Cargando…';
    fetch('datos.bin?t='+Date.now(),{cache:'no-store'}).then(function(r){ if(!r.ok) throw new Error('HTTP '+r.status); return r.arrayBuffer(); }).then(function(buf){
      var archivo=new Uint8Array(buf);
      if(archivo.length<48||String.fromCharCode(archivo[0],archivo[1],archivo[2],archivo[3])!=='ALP1') throw new Error('archivo de datos no reconocido');
      var sal=archivo.slice(4,20);
      function pedir(){ boton.disabled=false; estado.textContent='Escriba la clave para ver el panel.'; campo.focus(); }
      form.addEventListener('submit',function(ev){ ev.preventDefault(); if(boton.disabled) return; boton.disabled=true; error.hidden=true; estado.textContent='Abriendo…';
        var llave; llaveDeClave(campo.value,sal).then(function(l){ llave=l; return descifrar(archivo,l); }).then(function(paquete){
          if(document.getElementById('al-recordar').checked){ try{ localStorage.setItem(GUARDA,JSON.stringify({sal:b64(sal),llave:b64(llave),vence:Date.now()+30*86400000})); }catch(e){} }
          campo.value=''; mostrar(paquete);
        }).catch(function(){ error.hidden=false; campo.value=''; pedir(); }); });
      var g=guardada(sal);
      if(g){ descifrar(archivo,g).then(mostrar).catch(function(){ olvidar(); pedir(); }); } else { pedir(); }
    }).catch(function(e){ estado.textContent='No se pudieron cargar los datos. Revise su conexión y vuelva a intentar. ('+(e.message||e)+')'; });
  };
})();
