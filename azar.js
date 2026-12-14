// Azar comprobable: SHA-256 de la lista cerrada + hora exacta + semilla pública.
(function () {
  // SHA-256 (texto UTF-8 → hex), sin depender de crypto.subtle.
  const K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
  function sha256(texto) {
    const b = new TextEncoder().encode(texto);
    const l = b.length, nb = ((l + 9 + 63) >> 6) << 6;
    const m = new Uint8Array(nb); m.set(b); m[l] = 0x80;
    const dv = new DataView(m.buffer);
    dv.setUint32(nb - 4, (l * 8) >>> 0); dv.setUint32(nb - 8, Math.floor(l / 0x20000000));
    const H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    const W = new Uint32Array(64);
    const r = (x, n) => (x >>> n) | (x << (32 - n));
    for (let o = 0; o < nb; o += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = r(W[i-15],7) ^ r(W[i-15],18) ^ (W[i-15] >>> 3);
        const s1 = r(W[i-2],17) ^ r(W[i-2],19) ^ (W[i-2] >>> 10);
        W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
      }
      let [a,b2,c,d,e,f,g,h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (r(e,6) ^ r(e,11) ^ r(e,25)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) >>> 0;
        const t2 = ((r(a,2) ^ r(a,13) ^ r(a,22)) + ((a & b2) ^ (a & c) ^ (b2 & c))) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b2; b2 = a; a = (t1 + t2) >>> 0;
      }
      H[0]+=a; H[1]+=b2; H[2]+=c; H[3]+=d; H[4]+=e; H[5]+=f; H[6]+=g; H[7]+=h;
    }
    return [...H].map(x => x.toString(16).padStart(8, '0')).join('');
  }

  const ALGORITMO = 'huella = SHA-256(participantes ordenados, uno por línea) · semilla = SHA-256(huella + "|" + clave), con clave = "drand-quicknet:<ronda>:<randomness>" (número público de drand, quicknet) o, sin internet, "<fecha>|<texto público>" · elección k: SHA-256(semilla + ":" + k), sus 13 primeras cifras hex / 16^13 × participantes que quedan = posición en la lista ordenada; el elegido sale de la lista y se repite.';

  function ordenar(lista) {
    return [...new Set(lista)].sort((a, b) => a.localeCompare(b, 'es'));
  }

  // clave = lo que se mezcla con la huella para sacar la semilla:
  //   sorteo público: 'drand-quicknet:<ronda>:<randomness>' (número público que nadie controla)
  //   sorteo local:   '<fecha ISO>|<texto público>' (versión anterior)
  function sortearClave(lista, clave, n, fechaId) {
    const participantes = ordenar(lista);
    const huella = sha256(participantes.join('\n'));
    const semilla = sha256(huella + '|' + clave);
    const quedan = [...participantes];
    const elegidos = [], pasos = [];
    for (let k = 0; k < n && quedan.length; k++) {
      const h = sha256(semilla + ':' + k);
      const x = parseInt(h.slice(0, 13), 16) / Math.pow(16, 13);
      const i = Math.floor(x * quedan.length);
      pasos.push({ k, hash: h, x, i, de: quedan.length, lista: [...quedan], usuario: quedan[i] });
      elegidos.push(quedan.splice(i, 1)[0]);
    }
    const id = 'LF-' + String(fechaId || '').slice(0, 10).replace(/-/g, '') + '-' + semilla.slice(0, 6).toUpperCase();
    return { participantes, huella, semilla, elegidos, pasos, id };
  }
  function sortear(lista, fecha, extra, n) { return sortearClave(lista, fecha + '|' + (extra || ''), n, fecha); }
  const claveDrand = (ronda, randomness) => 'drand-quicknet:' + ronda + ':' + randomness;

  // Generador pseudoaleatorio con semilla (para animaciones repetibles).
  function rng(semillaHex) {
    let s = parseInt(semillaHex.slice(0, 8), 16) || 1;
    return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; };
  }

  window.AZAR = { sha256, sortear, sortearClave, claveDrand, ordenar, rng, ALGORITMO };
})();
