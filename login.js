/* login.js — Automovio
   Fonte única de autenticação: acessos/usuarios.

   ESCOPO DE usuarios.*
   - Com *.* (ou departamento administrador): administra todos os usuários.
   - Sem *.*: administra apenas usuários do PRÓPRIO departamento e nunca
     um administrador.

   CHAVE x NOME
   O Firebase não aceita ponto em nome de chave. A chave é sempre segura
   (letras, números e _) e o nome visível fica no campo "usuario".
     chave   : gabriela_mattos
     usuario : gabriela.mattos

   v6.2: renomearUsuario e redefinirComEmail (esqueci minha senha). */
(function (g) {
"use strict";

var REF_USU = "acessos/usuarios";
var REF_DEP = "acessos/departamentos";

var SENHA_PADRAO   = "mudar";
var MAX_TENTATIVAS = 5;
var BLOQUEIO_SEG   = 30;
var TOKEN_VALIDADE = 3600;
var LS_MIGROU      = "automovio.chaves.v6";

var DEPARTAMENTOS_INICIAIS = ["administrador", "recebimento", "qualidade"];

var USUARIOS_INICIAIS = [
  { usuario:"admin",       senha:"mando123", perfil:"Administrador",
    departamento:"administrador", email:"", permissoes:["*.*"] },
  { usuario:"recebimento", senha:"mudar",    perfil:"Recebimento",
    departamento:"recebimento",   email:"",
    permissoes:["recebimento.ver","recebimento.criar","recebimento.editar",
                "recebimento.exportar","cadastro.ver"] },
  { usuario:"qualidade",   senha:"mudar",    perfil:"Qualidade",
    departamento:"qualidade",     email:"", permissoes:["cadastro.ver"] }
];

var _sessao = { usuario:null, perfil:null, permissoes:[], id:null };
var _tentativas = 0;
var _bloqueadoAte = 0;

function A(){ return g.AUTOMOVIO; }
function P(){ return g.PERMISSOES; }
function sha(t){ return A().sha256(t || ""); }
function agora(){ return Math.floor(Date.now()/1000); }

/* ============================================================
   NOME x CHAVE
   ============================================================ */
function semAcento(txt){
  var s = String(txt === null || txt === undefined ? "" : txt);
  try{ s = s.normalize("NFD").replace(/[\u0300-\u036f]/g, ""); }catch(e){}
  return s;
}

function nomeDeUsuario(usuario){
  var s = semAcento(usuario).trim().toLowerCase();
  s = s.replace(/\s+/g, "");
  s = s.replace(/[^a-z0-9._-]/g, "");
  return s;
}

function chaveSegura(nome){
  var s = semAcento(nome).trim().toLowerCase();
  s = s.replace(/[^a-z0-9]+/g, "_");
  s = s.replace(/_+/g, "_").replace(/^_+|_+$/g, "");
  return s.slice(0, 120);
}

function comparavel(txt){
  return semAcento(txt).trim().toLowerCase().replace(/[._\-\s]/g, "");
}

function nomeDoRegistro(chave, reg){
  if(reg && typeof reg === "object" && reg.usuario){
    return String(reg.usuario).toLowerCase();
  }
  return String(chave || "").toLowerCase().replace(/_/g, ".");
}

function acharChave(dados, usuario){
  var alvo = comparavel(usuario);
  if(!alvo) return null;

  var porNome = null, porChave = null, porTolerancia = null;

  Object.keys(dados || {}).forEach(function(k){
    var reg = dados[k];
    if(!reg || typeof reg !== "object") return;

    var nome = reg.usuario ? String(reg.usuario).toLowerCase() : "";
    if(nome && nome === String(usuario).trim().toLowerCase() && !porNome) porNome = k;
    if(A().low(k) === A().low(usuario) && !porChave) porChave = k;
    if(!porTolerancia && comparavel(nome || k.replace(/_/g, ".")) === alvo) porTolerancia = k;
  });

  return porNome || porChave || porTolerancia;
}

/* ============================================================
   ESCOPO
   ============================================================ */
function temTotal(permissoes){
  return !!(permissoes && permissoes.indexOf("*.*") >= 0);
}
function ehAdminDep(dep){
  var d = String(dep || "").trim().toLowerCase();
  return d === "administrador" || d === "admin";
}
function semTotal(lista){
  return (lista || []).filter(function(p){ return p !== "*.*"; });
}

function lerAtor(ator){
  if(!ator){
    return { total:true, departamento:"", permissoes:[], usuario:"" };
  }
  if(Object.prototype.toString.call(ator) === "[object Array]"){
    return {
      total: temTotal(ator),
      departamento: "",
      permissoes: ator.slice(),
      usuario: ""
    };
  }
  var perms = Array.isArray(ator.permissoes) ? ator.permissoes.slice() : [];
  return {
    total: temTotal(perms) || ehAdminDep(ator.departamento),
    departamento: String(ator.departamento || "").trim().toLowerCase(),
    permissoes: perms,
    usuario: String(ator.usuario || "").toLowerCase()
  };
}

function usuarioTotal(reg){
  return temTotal(reg && reg.permissoes) || ehAdminDep(reg && reg.departamento);
}

function dentroDoEscopo(ator, reg){
  if(ator.total) return true;
  if(!reg) return false;
  if(usuarioTotal(reg)) return false;
  if(!ator.departamento) return false;
  return String(reg.departamento || "").trim().toLowerCase() === ator.departamento;
}

function msgForaDoEscopo(ator){
  if(!ator.departamento){
    return "Seu usuário não tem departamento definido. Peça a um administrador para ajustar.";
  }
  return "Você só pode gerenciar usuários do departamento " + ator.departamento + ".";
}

/* ---------------------------------------------------------------- ID */
function proximoId(dados){
  var maior = 0;
  Object.keys(dados || {}).forEach(function(k){
    var d = dados[k];
    if(!d || typeof d !== "object") return;
    var ident = String(d.id || "");
    if(ident.indexOf("USR-") === 0){
      var n = parseInt(ident.substring(4), 10);
      if(!isNaN(n) && n > maior) maior = n;
    }
  });
  var s = String(maior + 1);
  while(s.length < 4) s = "0" + s;
  return "USR-" + s;
}

/* ---------------------------------------------------- departamentos */
function carregarDepartamentos(){
  return A().carregarSync(REF_DEP).then(function(r){
    if(r.erro || !r.dados) return DEPARTAMENTOS_INICIAIS.slice();
    var l = A().lista(r.dados);
    var nomes = l.map(function(x){
      return typeof x === "string" ? x : (x && x.nome) || "";
    }).filter(Boolean).map(function(x){ return String(x).toLowerCase(); });
    return nomes.length ? nomes : DEPARTAMENTOS_INICIAIS.slice();
  });
}

function gravarDepartamentos(lista){
  var unica = {};
  (lista || []).forEach(function(n){
    var v = String(n || "").trim().toLowerCase();
    if(v) unica[v] = v;
  });
  var mapa = {};
  Object.keys(unica).sort().forEach(function(k, i){
    mapa["D" + (i + 1)] = k;
  });
  return A().put(REF_DEP, mapa);
}

function criarDepartamento(nome){
  var n = String(nome || "").trim().toLowerCase();
  if(!n) return Promise.resolve({ ok:false, msg:"Informe o nome do departamento." });
  return carregarDepartamentos().then(function(lista){
    if(lista.indexOf(n) >= 0){
      return { ok:false, msg:"Departamento já existe." };
    }
    lista.push(n);
    return gravarDepartamentos(lista).then(function(){
      return { ok:true, msg:"Departamento criado." };
    }).catch(function(e){
      return { ok:false, msg:"Não foi possível salvar: " + (e.message || e) };
    });
  });
}

/* --------------------------------------------------------- usuários */
function carregarUsuarios(){
  return A().carregarSync(REF_USU).then(function(r){
    if(r.erro) throw new Error(r.erro);
    var d = r.dados;
    return (d && typeof d === "object") ? d : {};
  });
}

function normalizar(dados){
  var out = {};
  Object.keys(dados || {}).forEach(function(k){
    var d = dados[k];
    if(!d || typeof d !== "object") return;

    var dep = String(d.departamento || "recebimento").toLowerCase();
    var perms = Array.isArray(d.permissoes) ? d.permissoes.slice() : ["cadastro.ver"];
    if(ehAdminDep(dep) && perms.indexOf("*.*") < 0) perms = ["*.*"];

    out[k] = {
      id: d.id || "",
      usuario: nomeDoRegistro(k, d),
      perfil: d.perfil || (dep.charAt(0).toUpperCase() + dep.slice(1)),
      departamento: dep,
      email: d.email || "",
      senha_hash: d.senha_hash || "",
      permissoes: perms,
      deve_trocar: !!d.deve_trocar,
      token_reset: d.token_reset || null,
      token_expira: Number(d.token_expira || 0)
    };
  });
  return out;
}

function garantirUsuarios(){
  return carregarUsuarios().then(function(dados){
    if(dados && Object.keys(dados).length) return dados;

    var lista = {};
    var tarefas = USUARIOS_INICIAIS.map(function(info, i){
      return sha(info.senha).then(function(h){
        var s = String(i + 1);
        while(s.length < 4) s = "0" + s;
        var chave = chaveSegura(info.usuario);
        var reg = {
          id: "USR-" + s,
          usuario: nomeDeUsuario(info.usuario),
          senha_hash: h,
          perfil: info.perfil,
          departamento: info.departamento,
          email: info.email,
          permissoes: info.permissoes.slice(),
          deve_trocar: info.senha === SENHA_PADRAO,
          token_reset: null,
          token_expira: 0
        };
        lista[chave] = reg;
        return A().put(REF_USU + "/" + chave, reg);
      });
    });
    return Promise.all(tarefas).then(function(){ return lista; });
  });
}

function migrarNomes(dados){
  var feito = false;
  try{ feito = localStorage.getItem(LS_MIGROU) === "1"; }catch(e){}
  if(feito) return Promise.resolve(dados);

  var tarefas = [];

  Object.keys(dados || {}).forEach(function(k){
    var reg = dados[k];
    if(!reg || typeof reg !== "object") return;
    if(reg.usuario) return;

    reg.usuario = nomeDoRegistro(k, reg);
    tarefas.push(A().put(REF_USU + "/" + k, reg).catch(function(){}));
  });

  if(!tarefas.length) return Promise.resolve(dados);

  return Promise.all(tarefas).then(function(){
    try{ localStorage.setItem(LS_MIGROU, "1"); }catch(e){}
    return dados;
  }).catch(function(){ return dados; });
}

/* Perfil atualizado. "nome" é o nome do usuário (o login). */
function perfilPorUsuario(usuario){
  var u = String(usuario || "").trim();
  if(!u) return Promise.resolve(null);

  return garantirUsuarios()
    .then(migrarNomes)
    .then(function(dados){
      var chave = acharChave(dados, u);
      var reg = chave ? dados[chave] : null;
      if(!reg || typeof reg !== "object") return null;

      var perms = Array.isArray(reg.permissoes) ? reg.permissoes.slice() : [];
      var dep = String(reg.departamento || "").toLowerCase();
      if(ehAdminDep(dep) && perms.indexOf("*.*") < 0) perms = ["*.*"];

      var nome = nomeDoRegistro(chave, reg);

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

function listarUsuarios(ator){
  var a = lerAtor(ator);

  return garantirUsuarios()
    .then(migrarNomes)
    .then(function(dados){
      var norm = normalizar(dados);
      var out = [];

      Object.keys(norm).forEach(function(k){
        var d = norm[k];

        if(!a.total){
          if(!a.departamento) return;
          if(ehAdminDep(d.departamento)) return;
          if(d.departamento !== a.departamento) return;
        }

        out.push({
          chave: k,
          usuario: d.usuario,
          id: d.id,
          perfil: d.perfil,
          departamento: d.departamento,
          email: d.email,
          permissoes: d.permissoes,
          deve_trocar: d.deve_trocar,
          total: usuarioTotal(d)
        });
      });

      out.sort(function(x, y){
        return String(x.usuario).localeCompare(String(y.usuario));
      });
      return out;
    });
}

function criarUsuario(usuario, email, departamento, permissoes, senha, perfil, ator){
  var a = lerAtor(ator);
  var nome = nomeDeUsuario(usuario);
  var chave = chaveSegura(usuario);
  var dep = String(departamento || "").trim().toLowerCase();

  if(!nome) return Promise.resolve({ ok:false, msg:"Informe o nome de usuário.", id:null });
  if(nome.length < 3) return Promise.resolve({ ok:false, msg:"O usuário precisa ter ao menos 3 caracteres.", id:null });
  if(!chave) return Promise.resolve({ ok:false, msg:"Use letras e números no nome de usuário.", id:null });
  if(String(usuario).indexOf(" ") >= 0){
    return Promise.resolve({ ok:false, msg:"Não use espaços. Troque por ponto, como nome.sobrenome.", id:null });
  }
  if(!permissoes || !permissoes.length){
    return Promise.resolve({ ok:false, msg:"Selecione ao menos uma permissão.", id:null });
  }

  if(!a.total){
    if(!a.departamento){
      return Promise.resolve({ ok:false, msg:msgForaDoEscopo(a), id:null });
    }
    dep = a.departamento;
  }

  if(ehAdminDep(dep) && !a.total){
    return Promise.resolve({ ok:false,
      msg:"Apenas administradores podem criar usuários administradores.", id:null });
  }

  var listaFinal = ehAdminDep(dep) ? ["*.*"] : permissoes.slice();

  if(!a.total){
    listaFinal = listaFinal.filter(function(p){
      if(p === "*.*") return false;
      if(p.indexOf("usuarios.") === 0) return a.permissoes.indexOf(p) >= 0;
      return true;
    });
  }

  if(!listaFinal.length){
    return Promise.resolve({ ok:false, msg:"Selecione ao menos uma permissão.", id:null });
  }

  return garantirUsuarios().then(function(dados){
    if(acharChave(dados, nome)){
      return { ok:false, msg:"Este usuário já existe.", id:null };
    }

    var novoId = proximoId(dados);
    return sha(senha || SENHA_PADRAO).then(function(h){
      var reg = {
        id: novoId,
        usuario: nome,
        senha_hash: h,
        perfil: perfil || (dep.charAt(0).toUpperCase() + dep.slice(1)),
        departamento: dep,
        email: String(email || "").trim(),
        permissoes: listaFinal,
        deve_trocar: true,
        token_reset: null,
        token_expira: 0
      };
      return A().put(REF_USU + "/" + chave, reg).then(function(){
        return { ok:true, msg:"Usuário criado.", id:novoId, chave:chave };
      });
    });
  }).catch(function(e){
    return { ok:false, msg:"Não foi possível salvar o usuário: " + (e.message || e), id:null };
  });
}

function editarUsuario(usuario, email, departamento, permissoes, perfil, ator){
  var u = String(usuario || "").trim();
  if(!u) return Promise.resolve({ ok:false, msg:"Informe o usuário." });

  var a = lerAtor(ator);

  return garantirUsuarios().then(function(dados){
    var chave = acharChave(dados, u);
    var achado = chave ? dados[chave] : null;
    if(!achado) return { ok:false, msg:"Usuário não encontrado." };

    if(!dentroDoEscopo(a, achado)){
      return { ok:false, msg: usuarioTotal(achado)
        ? "Apenas administradores podem alterar um administrador."
        : msgForaDoEscopo(a) };
    }

    var dep = (departamento !== undefined && departamento !== null)
      ? String(departamento).trim().toLowerCase()
      : String(achado.departamento || "").toLowerCase();

    if(!a.total){
      if(ehAdminDep(dep)){
        return { ok:false, msg:"Apenas administradores podem promover alguém a administrador." };
      }
      dep = a.departamento;
    }

    var lista;
    if(ehAdminDep(dep)){
      lista = ["*.*"];
    } else if(permissoes){
      lista = permissoes.slice();
      if(!a.total){
        lista = lista.filter(function(p){
          if(p === "*.*") return false;
          if(p.indexOf("usuarios.") === 0) return a.permissoes.indexOf(p) >= 0;
          return true;
        });
      }
      if(!lista.length){
        return { ok:false, msg:"Selecione ao menos uma permissão." };
      }
    } else {
      lista = achado.permissoes || [];
    }

    if(A().low(chave) === "admin" && lista.indexOf("*.*") < 0){
      return { ok:false, msg:"O admin precisa manter a permissão total." };
    }

    var reg = {
      id: achado.id || proximoId(dados),
      usuario: achado.usuario || nomeDoRegistro(chave, achado),
      senha_hash: achado.senha_hash || "",
      perfil: perfil !== undefined && perfil !== null ? perfil : (achado.perfil || ""),
      departamento: dep,
      email: email !== undefined && email !== null
        ? String(email).trim() : (achado.email || ""),
      permissoes: lista,
      deve_trocar: !!achado.deve_trocar,
      token_reset: achado.token_reset || null,
      token_expira: Number(achado.token_expira || 0)
    };

    return A().put(REF_USU + "/" + chave, reg).then(function(){
      return { ok:true, msg:"Usuário atualizado.", chave:chave };
    });
  }).catch(function(e){
    return { ok:false, msg:"Não foi possível salvar: " + (e.message || e) };
  });
}

/* ------------------------------------------------------- renomear */
function renomearUsuario(antigo, novo, ator){
  var a = lerAtor(ator);
  var de = String(antigo || "").trim();
  var para = nomeDeUsuario(novo);

  if(!para) return Promise.resolve({ ok:false, msg:"Informe o novo nome de usuário." });
  if(para.length < 3) return Promise.resolve({ ok:false, msg:"Use ao menos 3 caracteres." });
  if(String(novo || "").indexOf(" ") >= 0){
    return Promise.resolve({ ok:false, msg:"Não use espaços. Troque por ponto, como nome.sobrenome." });
  }

  return garantirUsuarios().then(function(dados){
    var chaveDe = acharChave(dados, de);
    var reg = chaveDe ? dados[chaveDe] : null;
    if(!reg) return { ok:false, msg:"Usuário não encontrado." };

    if(!dentroDoEscopo(a, reg)){
      return { ok:false, msg: usuarioTotal(reg)
        ? "Apenas administradores podem renomear um administrador."
        : msgForaDoEscopo(a) };
    }

    if(A().low(chaveDe) === "admin"){
      return { ok:false, msg:"O usuário admin não pode ser renomeado." };
    }

    if(A().low(para) === A().low(nomeDoRegistro(chaveDe, reg))){
      return { ok:true, msg:"O nome não mudou.", usuario: para, chave: chaveDe };
    }

    if(acharChave(dados, para)){
      return { ok:false, msg:"Já existe um usuário com esse nome." };
    }

    var chavePara = chaveSegura(para);
    var novoReg = {};
    Object.keys(reg).forEach(function(k){ novoReg[k] = reg[k]; });
    novoReg.usuario = para;

    return A().put(REF_USU + "/" + chavePara, novoReg).then(function(){
      if(A().low(chavePara) === A().low(chaveDe)) return null;
      return A().del(REF_USU + "/" + chaveDe);
    }).then(function(){
      return { ok:true, msg:"Usuário renomeado.", usuario:para, chave:chavePara };
    });
  }).catch(function(e){
    return { ok:false, msg:"Não foi possível renomear: " + (e.message || e) };
  });
}

function excluirUsuario(usuario, ator){
  var u = String(usuario || "").trim();
  if(!u) return Promise.resolve({ ok:false, msg:"Informe o usuário." });

  var a = lerAtor(ator);

  return carregarUsuarios().then(function(dados){
    var chave = acharChave(dados, u);
    var achado = chave ? dados[chave] : null;
    if(!chave) return { ok:false, msg:"Usuário não encontrado." };
    if(A().low(chave) === "admin"){
      return { ok:false, msg:"O usuário admin não pode ser excluído." };
    }

    if(!dentroDoEscopo(a, achado)){
      return { ok:false, msg: usuarioTotal(achado)
        ? "Apenas administradores podem excluir um administrador."
        : msgForaDoEscopo(a) };
    }

    return A().del(REF_USU + "/" + chave).then(function(){
      return { ok:true, msg:"Usuário excluído." };
    });
  }).catch(function(e){
    return { ok:false, msg:"Não foi possível excluir: " + (e.message || e) };
  });
}

/* ------------------------------------------------------ autenticação */
function verificar(usuario, senha){
  var u = String(usuario || "").trim();
  var t = Date.now();
  if(t < _bloqueadoAte){
    return Promise.resolve({ ok:false,
      msg:"Aguarde " + Math.ceil((_bloqueadoAte - t) / 1000) + " s.",
      perfil:null, permissoes:[] });
  }

  return garantirUsuarios()
    .then(migrarNomes)
    .then(function(dados){
      var chave = acharChave(dados, u);
      var achado = chave ? dados[chave] : null;

      if(!achado){
        _tentativas += 1;
        if(_tentativas >= MAX_TENTATIVAS){
          _bloqueadoAte = Date.now() + BLOQUEIO_SEG * 1000;
          _tentativas = 0;
          return { ok:false, msg:"Bloqueado por " + BLOQUEIO_SEG + " s.",
                   perfil:null, permissoes:[] };
        }
        return { ok:false, msg:"Usuário não encontrado.", perfil:null, permissoes:[] };
      }

      return sha(senha || "").then(function(h){
        if(achado.senha_hash === h){
          _tentativas = 0;
          var perms = Array.isArray(achado.permissoes) ? achado.permissoes.slice() : [];
          var dep = String(achado.departamento || "").toLowerCase();
          if(ehAdminDep(dep) && perms.indexOf("*.*") < 0) perms = ["*.*"];
          return { ok:true, msg:"OK",
                   perfil: achado.perfil || "Usuário",
                   departamento: dep,
                   permissoes: perms,
                   id: achado.id || "",
                   deve_trocar: !!achado.deve_trocar,
                   usuario: nomeDoRegistro(chave, achado),
                   chave: chave };
        }
        _tentativas += 1;
        if(_tentativas >= MAX_TENTATIVAS){
          _bloqueadoAte = Date.now() + BLOQUEIO_SEG * 1000;
          _tentativas = 0;
          return { ok:false, msg:"Bloqueado por " + BLOQUEIO_SEG + " s.",
                   perfil:null, permissoes:[] };
        }
        return { ok:false,
                 msg:"Senha incorreta. (" + (MAX_TENTATIVAS - _tentativas) + " restante(s))",
                 perfil:null, permissoes:[] };
      });
    }).catch(function(e){
      return { ok:false, msg:"Falha ao ler usuários: " + (e.message || e),
               perfil:null, permissoes:[] };
    });
}

function trocarSenha(usuario, senhaAtual, nova){
  var u = String(usuario || "").trim();

  if(!nova || String(nova).length < 4){
    return Promise.resolve({ ok:false, msg:"A nova senha precisa ter ao menos 4 caracteres." });
  }
  var proibidas = ["mudar", "1234", "senha", "admin"];
  if(proibidas.indexOf(String(nova).toLowerCase()) >= 0){
    return Promise.resolve({ ok:false, msg:"Escolha uma senha diferente da padrão." });
  }

  return garantirUsuarios().then(function(dados){
    var chave = acharChave(dados, u);
    var achado = chave ? dados[chave] : null;
    if(!achado) return { ok:false, msg:"Usuário não encontrado." };

    return sha(senhaAtual || "").then(function(hAtual){
      if(achado.senha_hash !== hAtual){
        return { ok:false, msg:"Senha atual incorreta." };
      }
      return sha(nova).then(function(hNova){
        achado.senha_hash = hNova;
        achado.deve_trocar = false;
        achado.token_reset = null;
        achado.token_expira = 0;
        return A().put(REF_USU + "/" + chave, achado).then(function(){
          return { ok:true, msg:"Senha alterada com sucesso." };
        });
      });
    });
  }).catch(function(e){
    return { ok:false, msg:"Não foi possível salvar: " + (e.message || e) };
  });
}

/* ------------------------------------------- esqueci minha senha */
function redefinirComEmail(usuario, email, novaSenha){
  var u = String(usuario || "").trim();
  var mail = String(email || "").trim().toLowerCase();

  if(!u) return Promise.resolve({ ok:false, msg:"Informe o usuário." });
  if(!mail) return Promise.resolve({ ok:false, msg:"Informe o e-mail cadastrado." });
  if(!novaSenha || String(novaSenha).length < 4){
    return Promise.resolve({ ok:false, msg:"A nova senha precisa ter ao menos 4 caracteres." });
  }
  var proibidas = ["mudar", "1234", "senha", "admin"];
  if(proibidas.indexOf(String(novaSenha).toLowerCase()) >= 0){
    return Promise.resolve({ ok:false, msg:"Escolha uma senha diferente da padrão." });
  }

  return garantirUsuarios()
    .then(migrarNomes)
    .then(function(dados){
      var chave = acharChave(dados, u);
      var reg = chave ? dados[chave] : null;
      if(!reg) return { ok:false, msg:"Usuário não encontrado." };

      var cad = String(reg.email || "").trim().toLowerCase();
      if(!cad){
        return { ok:false,
          msg:"Este usuário não tem e-mail cadastrado.\nPeça a um administrador para redefinir." };
      }
      if(cad !== mail){
        return { ok:false, msg:"O e-mail não confere com o cadastro." };
      }

      return sha(novaSenha).then(function(h){
        reg.senha_hash = h;
        reg.deve_trocar = false;
        reg.token_reset = null;
        reg.token_expira = 0;
        return A().put(REF_USU + "/" + chave, reg).then(function(){
          return { ok:true, msg:"Senha redefinida. Entre com a nova senha." };
        });
      });
    }).catch(function(e){
      return { ok:false, msg:"Não foi possível salvar: " + (e.message || e) };
    });
}

/* --------------------------------------------- token de redefinição */
function tokenAleatorio(){
  var b = new Uint8Array(24);
  if(g.crypto && g.crypto.getRandomValues){
    g.crypto.getRandomValues(b);
  } else {
    for(var i=0;i<b.length;i++) b[i] = Math.floor(Math.random() * 256);
  }
  var bin = "";
  for(var j=0;j<b.length;j++) bin += String.fromCharCode(b[j]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function gerarTokenReset(usuario, ator){
  var u = String(usuario || "").trim();
  var a = lerAtor(ator);

  return garantirUsuarios().then(function(dados){
    var chave = acharChave(dados, u);
    var achado = chave ? dados[chave] : null;
    if(!achado){
      return { ok:false, msg:"Usuário não encontrado.", token:null, email:null, nome:null };
    }

    if(!dentroDoEscopo(a, achado)){
      return { ok:false, msg: usuarioTotal(achado)
        ? "Apenas administradores podem gerar código para um administrador."
        : msgForaDoEscopo(a), token:null, email:null, nome:null };
    }

    var tk = tokenAleatorio();
    achado.token_reset = tk;
    achado.token_expira = agora() + TOKEN_VALIDADE;
    return A().put(REF_USU + "/" + chave, achado).then(function(){
      return { ok:true, msg:"Token gerado.", token:tk,
               email: achado.email || "", nome: achado.perfil || chave };
    });
  }).catch(function(e){
    return { ok:false, msg:"Não foi possível gerar o token: " + (e.message || e),
             token:null, email:null, nome:null };
  });
}

function aplicarToken(usuario, token, novaSenha){
  var u = String(usuario || "").trim();

  if(!novaSenha || String(novaSenha).length < 4){
    return Promise.resolve({ ok:false, msg:"A nova senha precisa ter ao menos 4 caracteres." });
  }
  var proibidas = ["mudar", "1234", "senha", "admin"];
  if(proibidas.indexOf(String(novaSenha).toLowerCase()) >= 0){
    return Promise.resolve({ ok:false, msg:"Escolha uma senha diferente da padrão." });
  }

  return garantirUsuarios().then(function(dados){
    var chave = acharChave(dados, u);
    var achado = chave ? dados[chave] : null;
    if(!achado) return { ok:false, msg:"Usuário não encontrado." };
    if(!achado.token_reset) return { ok:false, msg:"Nenhum pedido de redefinição ativo." };
    if(Number(achado.token_expira || 0) < agora()){
      return { ok:false, msg:"O código expirou. Gere um novo." };
    }
    if(achado.token_reset !== String(token || "").trim()){
      return { ok:false, msg:"Código inválido." };
    }
    return sha(novaSenha).then(function(h){
      achado.senha_hash = h;
      achado.deve_trocar = false;
      achado.token_reset = null;
      achado.token_expira = 0;
      return A().put(REF_USU + "/" + chave, achado).then(function(){
        return { ok:true, msg:"Senha redefinida. Entre com a nova senha." };
      });
    });
  }).catch(function(e){
    return { ok:false, msg:"Não foi possível salvar: " + (e.message || e) };
  });
}

function redefinirSenhaAdmin(usuario, nova, ator){
  var u = String(usuario || "").trim();
  var senha = nova || SENHA_PADRAO;
  var a = lerAtor(ator);

  return garantirUsuarios().then(function(dados){
    var chave = acharChave(dados, u);
    var achado = chave ? dados[chave] : null;
    if(!achado) return { ok:false, msg:"Usuário não encontrado." };

    if(!dentroDoEscopo(a, achado)){
      return { ok:false, msg: usuarioTotal(achado)
        ? "Apenas administradores podem redefinir a senha de um administrador."
        : msgForaDoEscopo(a) };
    }

    return sha(senha).then(function(h){
      achado.senha_hash = h;
      achado.deve_trocar = true;
      achado.token_reset = null;
      achado.token_expira = 0;
      return A().put(REF_USU + "/" + chave, achado).then(function(){
        return { ok:true, msg:"Senha redefinida para o padrão." };
      });
    });
  }).catch(function(e){
    return { ok:false, msg:"Não foi possível redefinir: " + (e.message || e) };
  });
}

/* ------------------------------------------------------------ sessão */
function sessaoAtual(){
  return { usuario:_sessao.usuario, perfil:_sessao.perfil,
           permissoes:_sessao.permissoes.slice(), id:_sessao.id };
}

function entrarSessao(usuario, perfil, permissoes, id){
  _sessao.usuario = usuario;
  _sessao.perfil = perfil;
  _sessao.permissoes = (permissoes || []).slice();
  _sessao.id = id || null;
  A().gravarSessao({
    usuario: usuario,
    nome: usuario,
    perfil: perfil || "",
    permissoes: _sessao.permissoes
  });
}

function sair(){
  _sessao.usuario = null;
  _sessao.perfil = null;
  _sessao.permissoes = [];
  _sessao.id = null;
  A().sair();
}

function temPermissao(chave){
  return P().tem(_sessao.permissoes, chave);
}

g.LOGIN = {
  REF_USU: REF_USU,
  REF_DEP: REF_DEP,
  SENHA_PADRAO: SENHA_PADRAO,

  nomeDeUsuario: nomeDeUsuario,
  chaveSegura: chaveSegura,
  comparavel: comparavel,

  lerAtor: lerAtor,
  usuarioTotal: usuarioTotal,
  dentroDoEscopo: dentroDoEscopo,

  carregarDepartamentos: carregarDepartamentos,
  gravarDepartamentos: gravarDepartamentos,
  criarDepartamento: criarDepartamento,

  carregarUsuarios: carregarUsuarios,
  garantirUsuarios: garantirUsuarios,
  migrarNomes: migrarNomes,
  perfilPorUsuario: perfilPorUsuario,
  listarUsuarios: listarUsuarios,
  criarUsuario: criarUsuario,
  editarUsuario: editarUsuario,
  renomearUsuario: renomearUsuario,
  excluirUsuario: excluirUsuario,

  verificar: verificar,
  trocarSenha: trocarSenha,
  redefinirComEmail: redefinirComEmail,
  gerarTokenReset: gerarTokenReset,
  aplicarToken: aplicarToken,
  redefinirSenhaAdmin: redefinirSenhaAdmin,

  sessaoAtual: sessaoAtual,
  entrarSessao: entrarSessao,
  sair: sair,
  temPermissao: temPermissao
};
})(window);


