#!/usr/bin/env python3
"""Confere os idiomas: chaves e {valores} iguais aos do inglês, e toda chave usada no código existe."""
import json, re, sys
from pathlib import Path
D = Path(__file__).resolve().parent
L = {p.stem: json.loads(p.read_text()) for p in (D / "lang").glob("*.json")}
en, bad = L["en-US"], []
for c, d in L.items():
    bad += [f"{c}: falta {k}" for k in en.keys() - d.keys()] + [f"{c}: sobra {k}" for k in d.keys() - en.keys()]
    bad += [f"{c}: valores diferentes em {k}" for k in en.keys() & d.keys()
            if set(re.findall(r"{\w+}", en[k])) != set(re.findall(r"{\w+}", d[k]))]
src = "".join(p.read_text() for p in (D / "web").glob("*.*") if p.suffix in (".html", ".js"))
used = set(re.findall(r"""['"]((?:app|login|top|alert|host|guests?|size|action|svc|set|stack|srv|order|kind|ask|toast|theme|err|warn)\.[\w.]+)['"]""", src))
used |= {"err." + c for c in re.findall(r"""(?:Refuse\(|"error": )"(\w+)\"""", (D / "painel.py").read_text())}
bad += [f"código usa {k}, que não existe" for k in used - en.keys()
        if not k.endswith((".", ".js"))]  # prefixo montado no código ou nome de arquivo
print("\n".join(bad) or f"ok: {len(L)} idiomas, {len(en)} textos")
sys.exit(bool(bad))
