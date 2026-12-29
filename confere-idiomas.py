#!/usr/bin/env python3
"""Confere os idiomas: chaves e {valores} iguais aos do inglês, e toda chave usada no código existe."""
import json, re, sys
from pathlib import Path
D = Path(__file__).resolve().parent
L = {p.stem: json.loads(p.read_text()) for p in (D / "lang").glob("*.json")}
en, bad = L["en-US"], []
for c, d in L.items():
    base = d.pop("_base", None)   # variante: só traz o que muda em relação a outro idioma
    if base and (base not in L or json.loads((D / "lang" / f"{base}.json").read_text()).get("_base")):
        bad.append(f"{c}: _base inválido ({base})")
    bad += [f"{c}: falta {k}" for k in (set() if base else en.keys() - d.keys())] + [f"{c}: sobra {k}" for k in d.keys() - en.keys()]
    bad += [f"{c}: valores diferentes em {k}" for k in en.keys() & d.keys()
            if set(re.findall(r"{\w+}", en[k])) != set(re.findall(r"{\w+}", d[k]))]
src = "".join(p.read_text() for p in (D / "web").glob("*.*") if p.suffix in (".html", ".js"))
used = set(re.findall(r"""['"]((?:app|apps|port|login|top|alert|host|guests?|size|action|svc|set|stack|sch|srv|order|kind|ask|toast|view|node|hw|boot|drag|cf|task|tip|compose|con|pace|heat|log|yaml|guest|theme|err|warn|watch|bkp|drive|upd)\.[\w.]+)['"]""", src))
used |= {"err." + c for c in re.findall(r"""(?:Refuse\(|"error": )"(\w+)\"""", (D / "painel.py").read_text())}
bad += [f"código usa {k}, que não existe" for k in used - en.keys()
        if not k.endswith((".", ".js"))]  # prefixo montado no código ou nome de arquivo
print("\n".join(bad) or f"ok: {len(L)} idiomas, {len(en)} textos")
sys.exit(bool(bad))
