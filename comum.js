/* comum.js — Automovio v6.2
   Base compartilhada: config, Firebase REST, SHA-256, login unificado,
   troca de senha obrigatória no primeiro acesso, recuperação de senha por
   e-mail, permissões, utilidades, modal, toast e exportação CSV/XLSX.

   v6.1: sessao.nome passa a ser o NOME DO USUÁRIO (o login), não o perfil.
   v6.2: link "Esqueci minha senha" no login + paleta azul/vermelho/preto. */
(function (global) {
"use strict";

var CFG = {
  apiKey: "AIzaSyBQ7_k7huhS8oAyKp0OsbEajXFmrNxcrlo",
  databaseURL: "https://kyro-7cb7a-default-rtdb.firebaseio.com"
};

var REF = {
  usuarios: "acessos/usuarios",
  departamentos: "acessos/departamentos",
  fornecedores: "cadastros/fornecedores",
  armazens: "cadastros/armazens",
  produtos: "cadastros/produtos_mestre",
  leituras: "hl_inspecao/leituras",
  registros: "registros_inspecao"
};

var SENHA_PADRAO = "mudar";
var CHAVE_SESSAO = "automovio.sessao";

/* ============================ util ============================ */
function up(v){ return String(v === null || v === undefined ? "" : v).trim().toUpperCase(); }
function low(v){ return String(v === null || v === undefined ? "" : v).trim().toLowerCase(); }
function esc(v){
  return String(v === null || v === undefined ? "" : v)
    .replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}
function pnum(v){
  if(v === null || v === undefined || v === "") return 0;
  if(typeof v === "number") return isFinite(v) ? v : 0;
  var s = String(v).toUpperCase().replace("R$","").replace(/\s/g,"");
  if(s === "" || s === "#N/D" || s === "#N/A") return 0;
  if(s.indexOf(",") >= 0 && s.indexOf(".") >= 0){
    s = s.indexOf(".") < s.indexOf(",") ? s.replace(/\./g,"").replace(",",".") : s.replace(/,/g,"");
  } else {
    s = s.replace(",",".");
  }
  var n = parseFloat(s);
  return isNaN(n) ? 0 : n;
}
function qtd(v){ var n = Math.round(pnum(v)); return n > 0 ? n : 0; }
function fInt(v){ var n = qtd(v); return n > 0 ? String(n) : "-"; }
function lista(c){
  if(!c) return [];
  if(Array.isArray(c)) return c.filter(function(x){ return x; });
  if(typeof c === "object") return Object.values(c).filter(function(x){ return x; });
  return [];
}
function slug(t){
  var s = up(t).replace(/[^A-Z0-9]+/g,"_").replace(/^_+|_+$/g,"");
  return s.slice(0,80) || "SEM_CHAVE";
}
function hoje(){
  var d = new Date(), p = function(n){ return String(n).padStart(2,"0"); };
  return d.getFullYear() + "-" + p(d.getMonth()+1) + "-" + p(d.getDate());
}
function dataBr(iso){
  var s = String(iso === null || iso === undefined ? "" : iso).trim();
  var m = s.match(/^(\d{4})-(\d{2})-(\d{2})/);
  return m ? m[3] + "/" + m[2] + "/" + m[1] : s;
}
function uid(p){ return (p||"id") + "_" + Date.now() + "_" + Math.floor(Math.random()*999); }

function caixa(el, modo){
  if(!el) return;
  var tipo = (el.type || "").toLowerCase();
  if(tipo === "date" || tipo === "number" || tipo === "password" || tipo === "checkbox") return;
  if(modo === "low") el.setAttribute("autocapitalize","none");
  else el.setAttribute("autocapitalize","characters");
  var f = function(){
    var ini = this.selectionStart, fim = this.selectionEnd;
    var novo = modo === "low" ? this.value.toLowerCase() : this.value.toUpperCase();
    if(novo !== this.value){
      this.value = novo;
      try{ this.setSelectionRange(ini, fim); }catch(e){}
    }
  };
  el.addEventListener("input", f);
  el.addEventListener("keyup", f);
}

/* Nome visível de um registro de usuário: campo usuario, ou a chave com ponto. */
function nomeVisivel(chave, reg){
  if(reg && typeof reg === "object" && reg.usuario){
    return low(reg.usuario);
  }
  var k = low(chave);
  return k.replace(/_/g, ".");
}

/* ============================ SHA-256 ============================ */
function sha256Manual(txt){
  function rot(x,n){ return (x >>> n) | (x << (32-n)); }
  var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  var b = new TextEncoder().encode(txt), bit = b.length*8;
  var pd = new Uint8Array((((b.length+9)>>6)+1)<<6);
  pd.set(b); pd[b.length] = 0x80;
  var dv = new DataView(pd.buffer);
  dv.setUint32(pd.length-4, bit>>>0, false);
  dv.setUint32(pd.length-8, Math.floor(bit/4294967296), false);
  for(var o=0;o<pd.length;o+=64){
    var w = new Array(64).fill(0);
    for(var i=0;i<16;i++) w[i] = dv.getUint32(o+i*4,false);
    for(i=16;i<64;i++){
      var s0 = rot(w[i-15],7) ^ rot(w[i-15],18) ^ (w[i-15]>>>3);
      var s1 = rot(w[i-2],17) ^ rot(w[i-2],19) ^ (w[i-2]>>>10);
      w[i] = (w[i-16]+s0+w[i-7]+s1)|0;
    }
    var a=H[0],bb=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
    for(i=0;i<64;i++){
      var S1 = rot(e,6)^rot(e,11)^rot(e,25), ch = (e&f)^(~e&g);
      var t1 = (h+S1+ch+K[i]+w[i])|0;
      var S0 = rot(a,2)^rot(a,13)^rot(a,22), maj = (a&bb)^(a&c)^(bb&c);
      var t2 = (S0+maj)|0;
      h=g; g=f; f=e; e=(d+t1)|0; d=c; c=bb; bb=a; a=(t1+t2)|0;
    }
    H[0]=(H[0]+a)|0; H[1]=(H[1]+bb)|0; H[2]=(H[2]+c)|0; H[3]=(H[3]+d)|0;
    H[4]=(H[4]+e)|0; H[5]=(H[5]+f)|0; H[6]=(H[6]+g)|0; H[7]=(H[7]+h)|0;
  }
  return H.map(function(x){ return (x>>>0).toString(16).padStart(8,"0"); }).join("");
}
function sha256(txt){
  var s = String(txt === null || txt === undefined ? "" : txt);
  if(global.crypto && crypto.subtle && crypto.subtle.digest){
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))
      .then(function(buf){
        return Array.from(new Uint8Array(buf))
          .map(function(x){ return x.toString(16).padStart(2,"0"); }).join("");
      })
      .catch(function(){ return sha256Manual(s); });
  }
  return Promise.resolve(sha256Manual(s));
}

/* ============================ Firebase REST ============================ */
var TOKEN = null, TOKEN_TS = 0;

function token(){
  if(TOKEN && Date.now() - TOKEN_TS < 3000000) return Promise.resolve(TOKEN);
  return fetch("https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=" +
      encodeURIComponent(CFG.apiKey),
      { method:"POST", headers:{ "Content-Type":"application/json" },
        body: JSON.stringify({ returnSecureToken:true }) })
    .then(function(r){
      return r.json().catch(function(){ return {}; }).then(function(d){
        if(!r.ok) throw new Error("auth " + ((d.error && d.error.message) || r.status));
        TOKEN = d.idToken; TOKEN_TS = Date.now(); return TOKEN;
      });
    });
}
function req(metodo, path, dados){
  return token().then(function(tk){
    var u = CFG.databaseURL.replace(/\/+$/,"") + "/" + path + ".json?auth=" + encodeURIComponent(tk);
    var init = { method: metodo, cache:"no-store" };
    if(dados !== undefined){
      init.headers = { "Content-Type":"application/json" };
      init.body = JSON.stringify(dados);
    }
    return fetch(u, init).then(function(r){
      if(!r.ok) throw new Error(metodo + " " + path + " HTTP " + r.status);
      return r.text();
    }).then(function(t){ return t ? JSON.parse(t) : null; });
  });
}
function get(p){ return req("GET", p); }
function put(p,d){ return req("PUT", p, d); }
function del(p){ return req("DELETE", p); }
function carregarSync(p){
  return get(p).then(function(d){ return { dados:d, erro:"" }; })
    .catch(function(e){ return { dados:null, erro:String(e.message || e) }; });
}

/* ============================ Permissões ============================ */
function doModulo(m){
  var cat = {
    inspecao: ["ver","criar","excluir","excel","produtos"],
    cadastro: ["ver","criar","editar","excluir","exportar"],
    pesagem: ["ver","criar","editar","excluir","exportar"],
    recebimento: ["ver","criar","editar","excluir","exportar","bipagem"],
    estoque: ["ver","criar","editar","excluir","movimentar","exportar","criticidade"],
    controle: ["ver","criar","editar","excluir","painel_tv","exportar"],
    treinamento: ["ver","criar","editar","excluir","excel"],
    usuarios: ["ver","criar","editar","excluir"]
  };
  return (cat[m] || []).map(function(c){ return m + "." + c; });
}
function preset(dep){
  var d = low(dep);
  if(d === "administrador" || d === "admin") return ["*.*"];
  if(d === "recebimento"){
    var l = [];
    ["pesagem","recebimento","estoque","controle","treinamento","cadastro"]
      .forEach(function(m){ l = l.concat(doModulo(m)); });
    return l;
  }
  if(d === "qualidade") return doModulo("inspecao").concat(doModulo("cadastro"));
  if(d === "operacional") return doModulo("inspecao").concat(["cadastro.ver"]);
  return ["cadastro.ver"];
}
function tem(permissoes, chave){
  if(!permissoes || !permissoes.length) return false;
  if(permissoes.indexOf("*.*") >= 0) return true;
  if(permissoes.indexOf(chave) >= 0) return true;
  return permissoes.indexOf(String(chave).split(".")[0] + ".*") >= 0;
}
function temTotal(permissoes){
  return !!(permissoes && permissoes.indexOf("*.*") >= 0);
}
function ehAdminDep(dep){
  var d = low(dep);
  return d === "administrador" || d === "admin";
}

/* ============================ Sessão ============================ */
function sessao(){
  try{ return JSON.parse(localStorage.getItem(CHAVE_SESSAO) || "null"); }
  catch(e){ return null; }
}
function gravarSessao(s){ localStorage.setItem(CHAVE_SESSAO, JSON.stringify(s)); }
function sair(){ localStorage.removeItem(CHAVE_SESSAO); }

function perfilAtual(usuario){
  var u = low(usuario);
  if(!u) return Promise.resolve(null);

  if(global.LOGIN && typeof global.LOGIN.perfilPorUsuario === "function"){
    return global.LOGIN.perfilPorUsuario(u).catch(function(){ return null; });
  }

  return carregarSync(REF.usuarios).then(function(r){
    if(r.erro) return null;
    var dados = r.dados || {};
    var chave = null, reg = null;
    Object.keys(dados).forEach(function(k){
      if(low(k) === u){ chave = k; reg = dados[k]; }
    });
    if(!reg || typeof reg !== "object") return null;

    var perms = Array.isArray(reg.permissoes) ? reg.permissoes.slice() : [];
    var dep = low(reg.departamento);
    if(ehAdminDep(dep) && perms.indexOf("*.*") < 0) perms = ["*.*"];

    var nome = nomeVisivel(chave, reg);

    return {
      usuario: nome,
      nome: nome,
      perfil: reg.perfil || "",
      departamento: dep,
      permissoes: perms,
      deve_trocar: !!reg.deve_trocar,
      id: reg.id || ""
    };
  }).catch(function(){ return null; });
}

/* ============================ Login ============================ */
function autenticar(usuario, senha){
  var u = low(usuario);
  if(!u || !senha) return Promise.resolve({ ok:false, msg:"Preencha usuário e senha." });

  if(global.LOGIN && typeof global.LOGIN.verificar === "function"){
    return global.LOGIN.verificar(u, senha).then(function(r){
      if(!r.ok) return { ok:false, msg:r.msg };

      var nome = r.usuario || u;

      var s = {
        usuario: nome,
        nome: nome,
        perfil: r.perfil || "",
        departamento: r.departamento || "",
        permissoes: r.permissoes || [],
        deve_trocar: !!r.deve_trocar,
        id: r.id || ""
      };
      gravarSessao(s);
      return { ok:true, s:s, padrao:!!r.deve_trocar };
    }).catch(function(e){
      return { ok:false, msg:"Falha ao autenticar: " + (e.message || e) };
    });
  }

  return carregarSync(REF.usuarios).then(function(r){
    if(r.erro){
      return { ok:false, msg:"Não consegui ler " + REF.usuarios + ".\n" + r.erro };
    }
    var dados = r.dados || {};
    var chave = null, reg = null;
    Object.keys(dados).forEach(function(k){
      if(low(k) === u){ chave = k; reg = dados[k]; }
    });
    if(!reg || typeof reg !== "object"){
      return { ok:false, msg:"Usuário não encontrado." };
    }
    return sha256(senha).then(function(h){
      if(reg.senha_hash !== h) return { ok:false, msg:"Senha incorreta." };

      var perms = Array.isArray(reg.permissoes) ? reg.permissoes.slice() : [];
      var dep = low(reg.departamento);
      if(ehAdminDep(dep) && perms.indexOf("*.*") < 0) perms = ["*.*"];

      var nome = nomeVisivel(chave, reg);

      var s = {
        usuario: nome,
        nome: nome,
        perfil: reg.perfil || "",
        departamento: dep,
        permissoes: perms,
        deve_trocar: !!reg.deve_trocar,
        id: reg.id || ""
      };
      gravarSessao(s);
      return { ok:true, s:s, padrao:!!reg.deve_trocar };
    });
  }).catch(function(e){
    return { ok:false, msg:"Falha de conexão: " + (e.message || e) };
  });
}

/* ============================ UI ============================ */
var toastTimer = null;
function toast(txt){
  var el = document.getElementById("toast-auto");
  if(!el){
    el = document.createElement("div");
    el.id = "toast-auto";
    el.style.cssText = "position:fixed;right:16px;bottom:16px;z-index:9800;padding:9px 14px;" +
      "border:1px solid #00306e;background:#00479f;color:#fff;font-size:12px;font-weight:bold;" +
      "max-width:340px;display:none;font-family:Arial,sans-serif";
    document.body.appendChild(el);
  }
  el.textContent = txt;
  el.style.display = "block";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function(){ el.style.display = "none"; }, 3200);
}

function modal(titulo, html, botoes){
  var w = document.createElement("div");
  w.style.cssText = "position:fixed;inset:0;background:rgba(16,20,24,.5);display:flex;" +
    "align-items:center;justify-content:center;z-index:8000;padding:20px;font-family:Arial,sans-serif";
  w.innerHTML = '<div style="background:#fff;border:1px solid #aab6c6;width:100%;max-width:600px;' +
    'max-height:92vh;overflow:auto">' +
    '<div style="background:#101418;color:#fff;padding:9px 14px;font-weight:bold;font-size:12.5px"' +
    '>' + titulo + '</div><div style="padding:12px 14px">' + html + '</div>' +
    '<div class="ft" style="padding:0 14px 12px;display:flex;gap:6px;justify-content:flex-end"></div></div>';
  document.body.appendChild(w);
  var ft = w.querySelector(".ft");
  (botoes || []).forEach(function(b){
    var bt = document.createElement("button");
    bt.textContent = b.texto;
    bt.style.cssText = "font:inherit;font-size:12px;cursor:pointer;padding:5px 11px;border:1px solid #aab6c6;" +
      (b.principal ? "background:#00479f;border-color:#00306e;color:#fff"
                   : "background:#fff;color:#1b2430");
    bt.onclick = function(){ b.acao(w); };
    ft.appendChild(bt);
  });
  w.addEventListener("keydown", function(e){ if(e.key === "Escape") w.remove(); });
  return w;
}

/* ---------- troca de senha obrigatória ---------- */
function modalTrocarSenha(s, senhaConhecida, cb){
  var pedirAtual = !senhaConhecida;

  var ov = document.createElement("div");
  ov.style.cssText = "position:fixed;inset:0;background:#eef1f6;display:flex;align-items:center;" +
    "justify-content:center;z-index:9700;padding:20px;font-family:Arial,sans-serif;overflow:auto";
  ov.innerHTML =
    '<div style="background:#fff;border:1px solid #aab6c6;width:100%;max-width:390px">' +
      '<div style="background:#101418;color:#fff;padding:14px 18px">' +
        '<div style="font-size:15px;font-weight:bold;letter-spacing:.05em">TROCAR SENHA</div>' +
        '<div style="font-size:10.5px;color:#b9c3d0;margin-top:3px">Primeiro acesso · ' +
          esc(s.usuario || "") + '</div>' +
      '</div>' +
      '<div style="height:4px;background:linear-gradient(90deg,#00479f 0%,#00479f 50%,#c60c30 50%,#c60c30 100%)"></div>' +
      '<div style="padding:14px 18px 18px">' +
        '<div style="font-size:11.5px;color:#5b6675;line-height:1.5;margin:0 0 10px">' +
          'Você está usando a senha padrão. Escolha uma nova senha para continuar.' +
        '</div>' +

        (pedirAtual
          ? '<label style="display:block;font-size:10px;color:#5b6675;text-transform:uppercase;margin:0 0 3px">Senha atual</label>' +
            '<input id="ts-atual" type="password" autocomplete="current-password" ' +
            'style="width:100%;box-sizing:border-box;font:inherit;font-size:16px;padding:8px;' +
            'border:1px solid #aab6c6;background:#fff">'
          : '') +

        '<label style="display:block;font-size:10px;color:#5b6675;text-transform:uppercase;margin:8px 0 3px">Nova senha</label>' +
        '<input id="ts-nova" type="password" autocomplete="new-password" ' +
        'style="width:100%;box-sizing:border-box;font:inherit;font-size:16px;padding:8px;' +
        'border:1px solid #aab6c6;background:#fff">' +

        '<label style="display:block;font-size:10px;color:#5b6675;text-transform:uppercase;margin:8px 0 3px">Confirmar nova senha</label>' +
        '<input id="ts-conf" type="password" autocomplete="new-password" ' +
        'style="width:100%;box-sizing:border-box;font:inherit;font-size:16px;padding:8px;' +
        'border:1px solid #aab6c6;background:#fff">' +

        '<div id="ts-msg" style="font-size:11px;color:#c60c30;min-height:15px;margin:6px 0;white-space:pre-line"></div>' +

        '<button id="ts-go" style="width:100%;padding:11px;font:inherit;font-size:12px;font-weight:bold;' +
        'background:#00479f;border:1px solid #00306e;color:#fff;cursor:pointer">SALVAR NOVA SENHA</button>' +
        '<button id="ts-sair" style="width:100%;padding:9px;font:inherit;font-size:11px;' +
        'background:#fff;border:1px solid #e0b4bd;color:#c60c30;cursor:pointer;margin-top:6px">Sair</button>' +

        '<div style="font-size:10.5px;color:#5b6675;line-height:1.5;margin:9px 0 0">' +
          'Mínimo de 4 caracteres. Não use mudar, 1234, senha ou admin.' +
        '</div>' +
      '</div>' +
    '</div>';
  document.body.appendChild(ov);

  var nova = ov.querySelector("#ts-nova");
  var conf = ov.querySelector("#ts-conf");
  var atual = ov.querySelector("#ts-atual");
  var m = ov.querySelector("#ts-msg");
  var b = ov.querySelector("#ts-go");

  function fechar(){ ov.remove(); }

  function salvar(){
    var senhaAtual = pedirAtual ? (atual.value || "") : senhaConhecida;
    var n1 = nova.value || "";
    var n2 = conf.value || "";

    if(!senhaAtual){ m.textContent = "Informe a senha atual."; return; }
    if(n1.length < 4){ m.textContent = "A nova senha precisa ter ao menos 4 caracteres."; return; }
    if(n1 !== n2){ m.textContent = "A confirmação não confere."; return; }

    b.disabled = true;
    b.textContent = "SALVANDO...";
    m.textContent = "";

    var L = global.LOGIN;
    if(!L || typeof L.trocarSenha !== "function"){
      b.disabled = false;
      b.textContent = "SALVAR NOVA SENHA";
      m.textContent = "Módulo de login não carregado.";
      return;
    }

    L.trocarSenha(s.usuario, senhaAtual, n1).then(function(r){
      b.disabled = false;
      b.textContent = "SALVAR NOVA SENHA";

      if(!r.ok){
        m.textContent = r.msg || "Não foi possível alterar a senha.";
        if(String(r.msg || "").toLowerCase().indexOf("atual") >= 0){
          nova.value = ""; conf.value = "";
          if(atual) atual.focus();
        }
        return;
      }

      s.deve_trocar = false;
      gravarSessao(s);
      fechar();
      toast("Senha alterada. Guarde a nova senha.");
      cb(s);
    }).catch(function(e){
      b.disabled = false;
      b.textContent = "SALVAR NOVA SENHA";
      m.textContent = "Falha ao salvar: " + (e.message || e);
    });
  }

  b.onclick = salvar;
  ov.addEventListener("keydown", function(e){
    if(e.key === "Enter"){ e.preventDefault(); salvar(); }
  });
  ov.querySelector("#ts-sair").onclick = function(){
    sair();
    location.reload();
  };
  setTimeout(function(){
    try{ (pedirAtual ? atual : nova).focus(); }catch(e){}
  }, 120);
}

/* ---------- esqueci minha senha ---------- */
function modalEsqueciSenha(aoFechar){
  var ov = document.createElement("div");
  ov.style.cssText = "position:fixed;inset:0;background:#eef1f6;display:flex;align-items:center;" +
    "justify-content:center;z-index:9600;padding:20px;font-family:Arial,sans-serif;overflow:auto";
  ov.innerHTML =
    '<div style="background:#fff;border:1px solid #aab6c6;width:100%;max-width:400px">' +
      '<div style="background:#101418;color:#fff;padding:14px 18px">' +
        '<div style="font-size:15px;font-weight:bold;letter-spacing:.05em">RECUPERAR SENHA</div>' +
        '<div style="font-size:10.5px;color:#b9c3d0;margin-top:3px">Informe usuário e e-mail cadastrado</div>' +
      '</div>' +
      '<div style="height:4px;background:linear-gradient(90deg,#00479f 0%,#00479f 50%,#c60c30 50%,#c60c30 100%)"></div>' +
      '<div style="padding:14px 18px 18px">' +

        '<label style="display:block;font-size:10px;color:#5b6675;text-transform:uppercase;margin:0 0 3px">Usuário</label>' +
        '<input id="rc-u" autocomplete="username" autocapitalize="none" spellcheck="false" ' +
        'style="width:100%;box-sizing:border-box;font:inherit;font-size:16px;padding:8px;' +
        'border:1px solid #aab6c6;background:#fff">' +

        '<label style="display:block;font-size:10px;color:#5b6675;text-transform:uppercase;margin:8px 0 3px">E-mail cadastrado</label>' +
        '<input id="rc-e" type="email" autocomplete="email" autocapitalize="none" spellcheck="false" ' +
        'style="width:100%;box-sizing:border-box;font:inherit;font-size:16px;padding:8px;' +
        'border:1px solid #aab6c6;background:#fff">' +

        '<label style="display:block;font-size:10px;color:#5b6675;text-transform:uppercase;margin:8px 0 3px">Nova senha</label>' +
        '<input id="rc-n" type="password" autocomplete="new-password" ' +
        'style="width:100%;box-sizing:border-box;font:inherit;font-size:16px;padding:8px;' +
        'border:1px solid #aab6c6;background:#fff">' +

        '<label style="display:block;font-size:10px;color:#5b6675;text-transform:uppercase;margin:8px 0 3px">Confirmar nova senha</label>' +
        '<input id="rc-c" type="password" autocomplete="new-password" ' +
        'style="width:100%;box-sizing:border-box;font:inherit;font-size:16px;padding:8px;' +
        'border:1px solid #aab6c6;background:#fff">' +

        '<div id="rc-m" style="font-size:11px;color:#c60c30;min-height:15px;margin:6px 0;white-space:pre-line"></div>' +

        '<button id="rc-go" style="width:100%;padding:11px;font:inherit;font-size:12px;font-weight:bold;' +
        'background:#00479f;border:1px solid #00306e;color:#fff;cursor:pointer">REDEFINIR SENHA</button>' +

        '<button id="rc-x" style="width:100%;padding:9px;font:inherit;font-size:11px;' +
        'background:#fff;border:1px solid #aab6c6;color:#1b2430;cursor:pointer;margin-top:6px">' +
        'Voltar ao login</button>' +

        '<div style="font-size:10.5px;color:#5b6675;line-height:1.5;margin:9px 0 0">' +
          'O e-mail precisa ser igual ao cadastrado pelo administrador. ' +
          'Sem e-mail no cadastro, peça a redefinição a um administrador.' +
        '</div>' +
      '</div>' +
    '</div>';
  document.body.appendChild(ov);

  var u = ov.querySelector("#rc-u"), e = ov.querySelector("#rc-e"),
      n = ov.querySelector("#rc-n"), c = ov.querySelector("#rc-c"),
      m = ov.querySelector("#rc-m"), b = ov.querySelector("#rc-go");

  caixa(u, "low");
  caixa(e, "low");

  var fechado = false;
  function fechar(){
    if(fechado) return;
    fechado = true;
    ov.remove();
    if(typeof aoFechar === "function") aoFechar();
  }

  function salvar(){
    var usuario = u.value.trim();
    var email = e.value.trim();

    if(!usuario){ m.textContent = "Informe o usuário."; u.focus(); return; }
    if(!email){ m.textContent = "Informe o e-mail cadastrado."; e.focus(); return; }
    if((n.value || "").length < 4){
      m.textContent = "A nova senha precisa ter ao menos 4 caracteres."; n.focus(); return;
    }
    if(n.value !== c.value){ m.textContent = "A confirmação não confere."; c.focus(); return; }

    b.disabled = true;
    b.textContent = "SALVANDO...";
    m.textContent = "";

    var L = global.LOGIN;
    if(!L || typeof L.redefinirComEmail !== "function"){
      b.disabled = false;
      b.textContent = "REDEFINIR SENHA";
      m.textContent = "Módulo de login não carregado.";
      return;
    }

    L.redefinirComEmail(usuario, email, n.value).then(function(r){
      b.disabled = false;
      b.textContent = "REDEFINIR SENHA";

      if(!r.ok){
        m.textContent = r.msg || "Não foi possível redefinir a senha.";
        return;
      }

      toast("Senha redefinida. Entre com a nova senha.");
      fechar();
    }).catch(function(err){
      b.disabled = false;
      b.textContent = "REDEFINIR SENHA";
      m.textContent = "Falha ao salvar: " + (err.message || err);
    });
  }

  b.onclick = salvar;
  ov.addEventListener("keydown", function(ev){
    if(ev.key === "Enter"){ ev.preventDefault(); salvar(); }
    if(ev.key === "Escape") fechar();
  });
  ov.querySelector("#rc-x").onclick = fechar;

  setTimeout(function(){ try{ u.focus(); }catch(err){} }, 100);
}

function montarLogin(cb){
  var ov = document.createElement("div");
  ov.style.cssText = "position:fixed;inset:0;background:#eef1f6;display:flex;align-items:center;" +
    "justify-content:center;z-index:9000;padding:20px;font-family:Arial,sans-serif";
  ov.innerHTML =
    '<div style="background:#fff;border:1px solid #aab6c6;width:100%;max-width:350px">' +
      '<div style="background:#101418;color:#fff;padding:16px 18px">' +
        '<div style="font-size:17px;font-weight:bold;letter-spacing:.09em">AUTOMOVIO</div>' +
        '<div style="font-size:10.5px;color:#b9c3d0;margin-top:3px">Sistema Logístico e BI Industrial</div>' +
      '</div>' +
      '<div style="height:4px;background:linear-gradient(90deg,#00479f 0%,#00479f 50%,#c60c30 50%,#c60c30 100%)"></div>' +
      '<div style="padding:14px 18px 18px">' +
        '<label style="display:block;font-size:10px;color:#5b6675;text-transform:uppercase;margin:0 0 3px">Usuário</label>' +
        '<input id="lg-u" autocomplete="username" autocapitalize="none" spellcheck="false"' +
        ' style="width:100%;box-sizing:border-box;font:inherit;font-size:16px;padding:8px;' +
        'border:1px solid #aab6c6;background:#fff">' +
        '<label style="display:block;font-size:10px;color:#5b6675;text-transform:uppercase;margin:8px 0 3px">Senha</label>' +
        '<input id="lg-p" type="password" autocomplete="current-password"' +
        ' style="width:100%;box-sizing:border-box;font:inherit;font-size:16px;padding:8px;' +
        'border:1px solid #aab6c6;background:#fff">' +
        '<div id="lg-m" style="font-size:11px;color:#c60c30;min-height:15px;margin:5px 0;white-space:pre-line"></div>' +
        '<button id="lg-go" style="width:100%;padding:11px;font:inherit;font-size:12px;font-weight:bold;' +
        'background:#00479f;border:1px solid #00306e;color:#fff;cursor:pointer">Entrar</button>' +
        '<button id="lg-esq" style="width:100%;padding:8px;font:inherit;font-size:11px;font-weight:bold;' +
        'background:#fff;border:1px solid #aab6c6;color:#00479f;cursor:pointer;margin-top:6px">' +
        'Esqueci minha senha</button>' +
        '<div style="font-size:10.5px;color:#5b6675;line-height:1.5;margin:9px 0 0">' +
        'Mesmo usuário e senha no computador e no celular. ' +
        'No primeiro acesso o sistema pede para trocar a senha.</div>' +
      '</div>' +
    '</div>';
  document.body.appendChild(ov);

  var u = ov.querySelector("#lg-u"), p = ov.querySelector("#lg-p"),
      m = ov.querySelector("#lg-m"), b = ov.querySelector("#lg-go");
  caixa(u, "low");

  function go(){
    m.textContent = "";
    b.disabled = true;
    b.textContent = "Entrando...";

    var senhaDigitada = p.value;

    autenticar(u.value, senhaDigitada).then(function(r){
      if(r.ok){
        ov.remove();
        if(r.s.deve_trocar){
          modalTrocarSenha(r.s, senhaDigitada, function(s){ cb(s); });
          return;
        }
        cb(r.s);
        return;
      }
      m.textContent = r.msg;
      b.disabled = false;
      b.textContent = "Entrar";
      p.value = "";
      p.focus();
    });
  }
  b.onclick = go;
  ov.addEventListener("keydown", function(e){ if(e.key === "Enter") go(); });

  ov.querySelector("#lg-esq").onclick = function(){
    ov.remove();
    modalEsqueciSenha(function(){ montarLogin(cb); });
  };

  setTimeout(function(){ u.focus(); }, 80);
}

function exigirLogin(cb){
  var s = sessao();
  if(!s || !s.usuario){ montarLogin(cb); return; }

  perfilAtual(s.usuario).then(function(fresh){
    var atual;

    if(fresh && fresh.permissoes){
      atual = {
        usuario: fresh.usuario,
        nome: fresh.nome,
        perfil: fresh.perfil,
        departamento: fresh.departamento,
        permissoes: fresh.permissoes,
        deve_trocar: !!fresh.deve_trocar,
        id: fresh.id
      };
      gravarSessao(atual);
    } else {
      atual = s;
    }

    if(atual.deve_trocar){
      modalTrocarSenha(atual, null, function(novo){ cb(novo); });
      return;
    }
    cb(atual);
  }).catch(function(){
    if(s && s.deve_trocar){
      modalTrocarSenha(s, null, function(novo){ cb(novo); });
      return;
    }
    cb(s);
  });
}

function iniciarModulo(cb){
  var feito = false;
  function entregar(s){
    if(feito || !s || !s.usuario) return;
    feito = true;
    gravarSessao(s);
    cb(s);
  }
  window.addEventListener("message", function(ev){
    var d = ev.data;
    if(d && d.tipo === "automovio:sessao") entregar(d.sessao);
  });
  if(window.parent && window.parent !== window){
    try{ window.parent.postMessage({ tipo:"automovio:pedir" }, "*"); }catch(e){}
    setTimeout(function(){ if(feito) return; exigirLogin(entregar); }, 500);
  } else {
    exigirLogin(entregar);
  }
}

/* ============================ Download ============================ */
function baixarBlob(nome, blob){
  var a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = nome;
  document.body.appendChild(a);
  a.click();
  setTimeout(function(){ URL.revokeObjectURL(a.href); a.remove(); }, 1500);
}
function baixar(nome, conteudo, tipo){
  baixarBlob(nome, new Blob([conteudo], { type: tipo }));
}
function csv(nome, cabecalho, linhas){
  var t = [cabecalho.map(function(c){ return '"' + String(c).replace(/"/g,'""') + '"'; }).join(";")];
  linhas.forEach(function(l){
    t.push(l.map(function(v){
      return '"' + String(v === null || v === undefined ? "" : v).replace(/"/g,'""') + '"';
    }).join(";"));
  });
  baixar(nome, "\uFEFF" + t.join("\r\n"), "text/csv;charset=utf-8");
}

/* ============================ XLSX ============================ */
var TAB_CRC = (function(){
  var t = new Uint32Array(256);
  for(var n=0;n<256;n++){
    var c = n;
    for(var k=0;k<8;k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(bytes){
  var c = 0xFFFFFFFF;
  for(var i=0;i<bytes.length;i++) c = TAB_CRC[(c ^ bytes[i]) & 255] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}
function u8txt(s){ return new TextEncoder().encode(s); }

function zipar(arqs){
  var partes = [], centrais = [], off = 0;
  for(var i=0;i<arqs.length;i++){
    var a = arqs[i], nome = u8txt(a.nome), dados = a.dados, crc = crc32(dados);
    var lh = new Uint8Array(30 + nome.length), dl = new DataView(lh.buffer);
    dl.setUint32(0, 0x04034b50, true);
    dl.setUint16(4, 20, true);
    dl.setUint16(6, 0x0800, true);
    dl.setUint16(8, 0, true);
    dl.setUint16(10, 0, true);
    dl.setUint16(12, 0x21, true);
    dl.setUint32(14, crc, true);
    dl.setUint32(18, dados.length, true);
    dl.setUint32(22, dados.length, true);
    dl.setUint16(26, nome.length, true);
    dl.setUint16(28, 0, true);
    lh.set(nome, 30);
    partes.push(lh); partes.push(dados);

    var cd = new Uint8Array(46 + nome.length), dc = new DataView(cd.buffer);
    dc.setUint32(0, 0x02014b50, true);
    dc.setUint16(4, 20, true);
    dc.setUint16(6, 20, true);
    dc.setUint16(8, 0x0800, true);
    dc.setUint16(10, 0, true);
    dc.setUint16(12, 0, true);
    dc.setUint16(14, 0x21, true);
    dc.setUint32(16, crc, true);
    dc.setUint32(20, dados.length, true);
    dc.setUint32(24, dados.length, true);
    dc.setUint16(28, nome.length, true);
    dc.setUint16(30, 0, true);
    dc.setUint16(32, 0, true);
    dc.setUint16(34, 0, true);
    dc.setUint16(36, 0, true);
    dc.setUint32(38, 0, true);
    dc.setUint32(42, off, true);
    cd.set(nome, 46);
    centrais.push(cd);

    off += lh.length + dados.length;
  }
  var tamCD = 0;
  for(var j=0;j<centrais.length;j++) tamCD += centrais[j].length;
  var eo = new Uint8Array(22), de = new DataView(eo.buffer);
  de.setUint32(0, 0x06054b50, true);
  de.setUint16(4, 0, true);
  de.setUint16(6, 0, true);
  de.setUint16(8, arqs.length, true);
  de.setUint16(10, arqs.length, true);
  de.setUint32(12, tamCD, true);
  de.setUint32(16, off, true);
  de.setUint16(20, 0, true);

  var tudo = partes.concat(centrais);
  tudo.push(eo);
  return new Blob(tudo, { type:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" });
}
function colLetra(idx){
  var s = "", n = idx + 1;
  while(n > 0){
    var r = (n - 1) % 26;
    s = String.fromCharCode(65 + r) + s;
    n = Math.floor((n - 1) / 26);
  }
  return s;
}
function xmlTxt(v){
  return String(v === null || v === undefined ? "" : v)
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, "")
    .replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}
var XCAB = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n';

function partesXlsx(aba, cab, larg, linhas, nums){
  var nCols = cab.length, nLin = linhas.length;
  var area = "A1:" + colLetra(nCols - 1) + (nLin + 1);
  var cols = "";
  for(var i=0;i<nCols;i++){
    cols += '<col min="' + (i+1) + '" max="' + (i+1) + '" width="' +
            ((larg[i]||140)/7).toFixed(2) + '" customWidth="1"/>';
  }
  var rows = '<row r="1" ht="24" customHeight="1">';
  for(var c=0;c<nCols;c++){
    rows += '<c r="' + colLetra(c) + '1" s="1" t="inlineStr"><is><t xml:space="preserve">' +
            xmlTxt(cab[c]) + '</t></is></c>';
  }
  rows += '</row>';

  for(var li=0; li<nLin; li++){
    var r = li + 2;
    rows += '<row r="' + r + '">';
    for(var ci=0; ci<nCols; ci++){
      var bruto = linhas[li][ci];
      var txt = String(bruto === null || bruto === undefined || bruto === "" ? "-" : bruto);
      var ref = colLetra(ci) + r;
      if(nums.indexOf(ci) >= 0 && /^-?\d+(\.\d+)?$/.test(txt.replace(",", "."))){
        rows += '<c r="' + ref + '" s="3"><v>' + txt.replace(",", ".") + '</v></c>';
      } else {
        rows += '<c r="' + ref + '" s="2" t="inlineStr"><is><t xml:space="preserve">' +
                xmlTxt(txt) + '</t></is></c>';
      }
    }
    rows += '</row>';
  }

  var sheet = XCAB +
'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
'<dimension ref="' + area + '"/>' +
'<sheetViews><sheetView tabSelected="1" workbookViewId="0">' +
'<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>' +
'<selection pane="bottomLeft" activeCell="A2" sqref="A2"/>' +
'</sheetView></sheetViews>' +
'<sheetFormatPr defaultRowHeight="15"/>' +
'<cols>' + cols + '</cols>' +
'<sheetData>' + rows + '</sheetData>' +
'<autoFilter ref="' + area + '"/>' +
'<pageMargins left="0.4" right="0.4" top="0.6" bottom="0.6" header="0.3" footer="0.3"/>' +
'</worksheet>';

  var styles = XCAB +
'<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
'<fonts count="2">' +
'<font><sz val="10"/><name val="Arial"/></font>' +
'<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Arial"/></font>' +
'</fonts>' +
'<fills count="3">' +
'<fill><patternFill patternType="none"/></fill>' +
'<fill><patternFill patternType="gray125"/></fill>' +
'<fill><patternFill patternType="solid"><fgColor rgb="FF3C3C3C"/><bgColor indexed="64"/></patternFill></fill>' +
'</fills>' +
'<borders count="3">' +
'<border><left/><right/><top/><bottom/><diagonal/></border>' +
'<border><left style="thin"><color rgb="FFD0D0D0"/></left>' +
'<right style="thin"><color rgb="FFD0D0D0"/></right>' +
'<top style="thin"><color rgb="FFD0D0D0"/></top>' +
'<bottom style="thin"><color rgb="FFD0D0D0"/></bottom><diagonal/></border>' +
'<border><left/><right/><top/>' +
'<bottom style="medium"><color rgb="FF000000"/></bottom><diagonal/></border>' +
'</borders>' +
'<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>' +
'<cellXfs count="4">' +
'<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>' +
'<xf numFmtId="0" fontId="1" fillId="2" borderId="2" xfId="0" applyFont="1" applyFill="1"' +
' applyBorder="1" applyAlignment="1">' +
'<alignment horizontal="center" vertical="center" wrapText="1"/></xf>' +
'<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1">' +
'<alignment vertical="center"/></xf>' +
'<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1">' +
'<alignment horizontal="right" vertical="center"/></xf>' +
'</cellXfs>' +
'<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>' +
'</styleSheet>';

  var workbook = XCAB +
'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"' +
' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
'<sheets><sheet name="' + xmlTxt(aba) + '" sheetId="1" r:id="rId1"/></sheets>' +
'</workbook>';

  var wbRels = XCAB +
'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
'<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' +
'</Relationships>';

  var rels = XCAB +
'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>' +
'</Relationships>';

  var types = XCAB +
'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
'<Default Extension="xml" ContentType="application/xml"/>' +
'<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
'<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
'<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' +
'</Types>';

  return [
    { nome:"[Content_Types].xml", dados: u8txt(types) },
    { nome:"_rels/.rels", dados: u8txt(rels) },
    { nome:"xl/workbook.xml", dados: u8txt(workbook) },
    { nome:"xl/_rels/workbook.xml.rels", dados: u8txt(wbRels) },
    { nome:"xl/styles.xml", dados: u8txt(styles) },
    { nome:"xl/worksheets/sheet1.xml", dados: u8txt(sheet) }
  ];
}

function excel(nome, aba, cabecalho, larguras, linhas, numericas){
  var arquivo = String(nome || "Export").replace(/\.(xlsx|xls|csv)$/i, "") + ".xlsx";
  var nomeAba = String(aba || "Dados").replace(/[\\\/\?\*\[\]:]/g, " ").slice(0,31) || "Dados";
  baixarBlob(arquivo, zipar(partesXlsx(nomeAba, cabecalho, larguras, linhas, numericas || [])));
}

/* ============================ Export ============================ */
global.AUTOMOVIO = {
  CFG: CFG, REF: REF, SENHA_PADRAO: SENHA_PADRAO,
  up: up, low: low, esc: esc, pnum: pnum, qtd: qtd, fInt: fInt,
  lista: lista, slug: slug, hoje: hoje, dataBr: dataBr, uid: uid, caixa: caixa,
  nomeVisivel: nomeVisivel,
  sha256: sha256, get: get, put: put, del: del, carregarSync: carregarSync,
  doModulo: doModulo, preset: preset, tem: tem, temTotal: temTotal,
  ehAdminDep: ehAdminDep,
  sessao: sessao, gravarSessao: gravarSessao, sair: sair,
  perfilAtual: perfilAtual,
  autenticar: autenticar, exigirLogin: exigirLogin, iniciarModulo: iniciarModulo,
  modalTrocarSenha: modalTrocarSenha, modalEsqueciSenha: modalEsqueciSenha,
  toast: toast, modal: modal, baixar: baixar, baixarBlob: baixarBlob,
  csv: csv, excel: excel
};
})(window);


