(() => {
  const arregla = s => s.normalize('NFC').toLowerCase().trim().replace(/\s+/g, ' ');
  const bytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const f = document.getElementById('puerta'), aviso = document.getElementById('aviso'), boton = f.querySelector('button'), campo = document.getElementById('clave');
  const carga = () => window.CONTENIDO ? Promise.resolve() : new Promise((ok, no) => {
    const s = document.createElement('script'); s.src = 'contenido.js'; s.onload = ok; s.onerror = () => { s.remove(); no(new Error('carga')); }; document.head.append(s);
  });
  carga().catch(() => { });
  const lista = async clave => {
    await carga();
    const D = window.CONTENIDO, S = crypto.subtle;
    const base = await S.importKey('raw', new TextEncoder().encode(arregla(clave)), 'PBKDF2', false, ['deriveKey']);
    const llave = await S.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: bytes(D.sal), iterations: D.vueltas }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    return new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv: bytes(D.iv) }, llave, bytes(D.datos)));
  };
  const aTexto = b => { let s = ''; for (let i = 0; i < b.length; i += 32768) s += String.fromCharCode.apply(null, b.subarray(i, i + 32768)); return btoa(s); };
  const monta = b => {
    const n = new DataView(b.buffer).getUint32(0, true), I = JSON.parse(new TextDecoder().decode(b.subarray(4, 4 + n)));
    let p = 4 + n; const sitio = [];
    for (const a of I.archivos) {
      const x = b.subarray(p, p += a.n);
      sitio.push([a.f, a.t.startsWith('font') ? 'data:' + a.t + ';base64,' + aTexto(x) : URL.createObjectURL(new Blob([x], { type: a.t }))]);
    }
    const cambia = t => sitio.reduce((s, [de, a]) => s.split(de).join(a), t);
    const css = document.createElement('style'); css.textContent = cambia(I.css);
    document.getElementById('estilo-puerta').replaceWith(css);
    document.body.innerHTML = cambia(I.cuerpo);
    delete window.CONTENIDO;
    for (const g of I.guiones) { const s = document.createElement('script'); s.textContent = cambia(g); document.body.append(s); }
  };
  f.onsubmit = async e => {
    e.preventDefault(); aviso.textContent = '';
    if (!window.crypto || !crypto.subtle) { aviso.textContent = 'Abre la página con https o en otro navegador.'; return; }
    boton.disabled = true; boton.textContent = 'Abriendo…';
    try { monta(await lista(campo.value)); }
    catch (x) {
      if (!f.isConnected) throw x;
      aviso.textContent = x.name === 'OperationError' ? 'Esa contraseña no es.' : 'No se ha podido abrir. Recarga la página.';
      boton.disabled = false; boton.textContent = 'Entrar'; campo.select();
    }
  };
})();
