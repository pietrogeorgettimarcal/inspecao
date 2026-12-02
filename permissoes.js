/* permissoes.js — Automovio
   Catálogo "<modulo>.<acao>". Módulo usuarios adicionado. */
(function (g) {
"use strict";

var MODULOS = ["pesagem", "recebimento", "inspecao", "estoque",
               "controle", "treinamento", "cadastro", "usuarios"];

/* [chave, rótulo, descrição] */
var CATALOGO = {
  pesagem: [
    ["ver",      "Visualizar pesagens", "Consultar lotes e notas"],
    ["criar",    "Criar pesagem",       "Adicionar novo lote"],
    ["editar",   "Editar pesagem",      "Alterar lote existente"],
    ["excluir",  "Excluir pesagem",     "Remover lote"],
    ["exportar", "Exportar pesagem",    "Gerar Excel/CSV"]
  ],
  recebimento: [
    ["ver",      "Visualizar recebimento", "Consultar pedidos e OTIF"],
    ["criar",    "Criar recebimento",      "Registrar entrada"],
    ["editar",   "Editar recebimento",     "Alterar registro"],
    ["excluir",  "Excluir recebimento",    "Remover registro"],
    ["exportar", "Exportar recebimento",   "Gerar Excel/CSV"],
    ["bipagem",  "Bipagem",                "Usar leitor de código"]
  ],
  inspecao: [
    ["ver",      "Visualizar inspeções", "Consultar leituras"],
    ["criar",    "Registrar leitura",    "Adicionar linha de inspeção"],
    ["excluir",  "Excluir leitura",      "Remover linha"],
    ["excel",    "Gerar Excel",          "Exportar planilha"],
    ["produtos", "Cadastrar produtos",   "Gerenciar catálogo e atalhos"]
  ],
  estoque: [
    ["ver",         "Visualizar estoque", "Consultar itens e saldos"],
    ["criar",       "Criar item",         "Cadastrar item"],
    ["editar",      "Editar item",        "Alterar item"],
    ["excluir",     "Excluir item",       "Remover item"],
    ["movimentar",  "Movimentar estoque", "Entrada/saída"],
    ["exportar",    "Exportar estoque",   "Gerar Excel/CSV"],
    ["criticidade", "Ver criticidade",    "Painel de criticidade"]
  ],
  controle: [
    ["ver",       "Visualizar controle", "Consultar lead time e docas"],
    ["criar",     "Criar registro",      "Novo registro de controle"],
    ["editar",    "Editar registro",     "Alterar registro"],
    ["excluir",   "Excluir registro",    "Remover registro"],
    ["painel_tv", "Painel TV",           "Exibir painel de TV"],
    ["exportar",  "Exportar controle",   "Gerar Excel/CSV"]
  ],
  treinamento: [
    ["ver",     "Visualizar IT", "Consultar instruções"],
    ["criar",   "Criar IT",      "Nova instrução de trabalho"],
    ["editar",  "Editar IT",     "Alterar instrução"],
    ["excluir", "Excluir IT",    "Remover instrução"],
    ["excel",   "Gerar Excel",   "Exportar IT em .xlsx"]
  ],
  cadastro: [
    ["ver",      "Visualizar cadastros", "Consultar fornecedores etc."],
    ["criar",    "Criar cadastro",       "Novo registro"],
    ["editar",   "Editar cadastro",      "Alterar registro"],
    ["excluir",  "Excluir cadastro",     "Remover registro"],
    ["exportar", "Exportar cadastros",   "Gerar Excel/CSV"]
  ],
  usuarios: [
    ["ver",     "Visualizar usuários", "Consultar usuários e permissões"],
    ["criar",   "Criar usuários",      "Cadastrar novas contas de acesso"],
    ["editar",  "Editar usuários",     "Alterar dados e permissões"],
    ["excluir", "Excluir usuários",    "Remover contas de acesso"]
  ]
};

function todas(){
  var out = [];
  for(var i=0;i<MODULOS.length;i++){
    out = out.concat(doModulo(MODULOS[i]));
  }
  return out;
}

function doModulo(modulo){
  var acoes = CATALOGO[modulo] || [];
  return acoes.map(function(a){ return modulo + "." + a[0]; });
}

function achar(modulo, acao){
  var lista = CATALOGO[modulo] || [];
  for(var i=0;i<lista.length;i++){
    if(lista[i][0] === acao) return lista[i];
  }
  return null;
}

function rotulo(chave){
  var p = String(chave || "").split(".");
  if(p.length < 2) return chave;
  var a = achar(p[0], p.slice(1).join("."));
  return a ? a[1] : chave;
}

function descricao(chave){
  var p = String(chave || "").split(".");
  if(p.length < 2) return "";
  var a = achar(p[0], p.slice(1).join("."));
  return a ? a[2] : "";
}

function modulosPermitidos(permissoes){
  var set = {};
  (permissoes || []).forEach(function(p){
    var i = String(p).indexOf(".");
    if(i > 0) set[String(p).substring(0, i)] = true;
  });
  return MODULOS.filter(function(m){ return set[m]; });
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

/* Departamento administrador recebe acesso total, incluindo usuarios.* */
function ehAdministrador(departamento){
  var d = String(departamento || "").trim().toLowerCase();
  return d === "administrador" || d === "admin";
}

function presetDepartamento(departamento){
  var d = String(departamento || "").trim().toLowerCase();

  if(d === "administrador" || d === "admin") return ["*.*"];

  if(d === "recebimento"){
    var l1 = [];
    ["pesagem","recebimento","estoque","controle","treinamento","cadastro"]
      .forEach(function(m){ l1 = l1.concat(doModulo(m)); });
    return l1;
  }

  if(d === "qualidade"){
    var l2 = [];
    ["inspecao","cadastro"].forEach(function(m){ l2 = l2.concat(doModulo(m)); });
    return l2;
  }

  return ["cadastro.ver"];
}

g.PERMISSOES = {
  MODULOS: MODULOS,
  CATALOGO: CATALOGO,
  todas: todas,
  doModulo: doModulo,
  rotulo: rotulo,
  descricao: descricao,
  modulosPermitidos: modulosPermitidos,
  tem: tem,
  temTotal: temTotal,
  ehAdministrador: ehAdministrador,
  presetDepartamento: presetDepartamento
};
})(window);


