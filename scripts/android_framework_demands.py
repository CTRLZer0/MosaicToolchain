#!/usr/bin/env python3
"""Turn Dependency Engine DEX member imports into an Android framework work queue."""
from __future__ import annotations
import argparse, json, re
from collections import defaultdict
from pathlib import Path

MEMBER_RE = re.compile(r"^(L[^;]+;)->([^:(]+)(\(.*\).+|:.+)$")

def load_json(path: Path) -> dict:
    data=json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data,dict): raise ValueError(f"{path}: JSON root must be an object")
    return data

def generated_keys(spec: dict) -> tuple[set[str],set[str]]:
    methods={f"{m['class']}->{m['name']}{m['prototype']}" for m in spec.get('methods',[]) if isinstance(m,dict)}
    fields={f"{f['class']}->{f['name']}:{f['type']}" for f in spec.get('staticFields',[]) if isinstance(f,dict)}
    return methods,fields

def demand_imports(report: dict, prefixes: tuple[str,...]) -> set[str]:
    out=set()
    for image in report.get('images',[]):
        if image.get('format')!='DEX': continue
        for imp in image.get('imports',[]):
            if imp.get('provider'): continue
            name=str(imp.get('name',''))
            owner=name.split('->',1)[0]
            if any(owner.startswith(p) for p in prefixes): out.add(name)
    return out

def prototype_parts(proto: str) -> tuple[str,str]:
    close=proto.find(')')
    return (proto[1:close],proto[close+1:]) if proto.startswith('(') and close>=0 else ('','')

def kind_for_descriptor(desc: str) -> str|None:
    if desc in {'Z'}: return 'bool'
    if desc in {'B','S','C','I'}: return 'int'
    if desc=='F': return 'float'
    if desc.startswith('L') or desc.startswith('['): return 'object'
    return None

def recipe_candidates(methods: set[str]) -> list[dict]:
    parsed={}
    by_owner=defaultdict(dict)
    for symbol in methods:
        m=MEMBER_RE.match(symbol)
        if not m or not m.group(3).startswith('('): continue
        owner,name,proto=m.groups(); parsed[symbol]=(owner,name,proto); by_owner[owner][(name,proto)]=symbol
    out=[]
    for symbol,(owner,name,proto) in parsed.items():
        args,ret=prototype_parts(proto)
        if name=='<init>' and ret=='V' and args=='':
            out.append({'symbol':symbol,'recipe':'constructor','confidence':'high'})
            continue
        if not name.startswith('set') or len(name)<=3 or ret!='V': continue
        kind=kind_for_descriptor(args)
        if kind is None: continue
        stem=name[3:]; getter='is'+stem if kind=='bool' else 'get'+stem
        get_symbol=by_owner[owner].get((getter,f"(){args}"))
        if not get_symbol and kind=='bool': get_symbol=by_owner[owner].get(('get'+stem,f"(){args}"))
        if not get_symbol: continue
        field=stem[0].lower()+stem[1:]
        getter_item={'symbol':get_symbol,'recipe':'property-get','kind':kind,'field':field,'confidence':'candidate'}
        setter_item={'symbol':symbol,'recipe':'property-set','kind':kind,'field':field,'confidence':'candidate'}
        if kind=='object': setter_item['objectType']=args
        out.append(getter_item); out.append(setter_item)
    unique={item['symbol']:item for item in out}
    return [unique[k] for k in sorted(unique)]

def manual_literal_matches(methods: set[str], source_root: Path|None) -> set[str]:
    if source_root is None: return set()
    texts=[]
    for path in source_root.rglob('*'):
        if path.suffix not in {'.cpp','.cc','.cxx','.h','.hpp','.mm'}: continue
        try: texts.append(path.read_text(encoding='utf-8',errors='ignore'))
        except OSError: pass
    matched=set()
    for symbol in methods:
        m=MEMBER_RE.match(symbol)
        if not m or not m.group(3).startswith('('): continue
        owner,name,proto=m.groups()
        name_lit=json.dumps(name); proto_lit=json.dumps(proto); owner_lit=json.dumps(owner)
        if any(owner_lit in text and name_lit in text and proto_lit in text for text in texts):
            matched.add(symbol)
    return matched

def build_report(deps: dict, spec: dict, prefixes: tuple[str,...], manual_methods: set[str]|None=None) -> dict:
    gm,gf=generated_keys(spec); demands=demand_imports(deps,prefixes)
    methods={x for x in demands if '->' in x and '(' in x}; fields={x for x in demands if '->' in x and '(' not in x}; classes={x for x in demands if '->' not in x}
    manual_methods=set(manual_methods or ())
    literal_matched=methods & manual_methods
    pending_methods=methods-gm-literal_matched; pending_fields=fields-gf
    owners=defaultdict(lambda:{'methods':0,'fields':0})
    for s in pending_methods: owners[s.split('->',1)[0]]['methods']+=1
    for s in pending_fields: owners[s.split('->',1)[0]]['fields']+=1
    return {'schemaVersion':1,'summary':{'classes':len(classes),'methods':len(methods),'fields':len(fields),'generatedMethods':len(methods&gm),'manualLiteralMethods':len(literal_matched),'generatedFields':len(fields&gf),'pendingMethods':len(pending_methods),'pendingFields':len(pending_fields)},'pendingMethods':sorted(pending_methods),'pendingFields':sorted(pending_fields),'manualLiteralMatches':sorted(literal_matched),'recipeCandidates':recipe_candidates(pending_methods),'owners':[{'class':k,**v} for k,v in sorted(owners.items(),key=lambda kv:(-(kv[1]['methods']+kv[1]['fields']),kv[0]))]}

def main() -> int:
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('deps_report',type=Path); ap.add_argument('--codegen',type=Path,required=True); ap.add_argument('--json',action='store_true')
    ap.add_argument('--prefix',action='append',default=[]); ap.add_argument('--runtime-source',type=Path)
    ap.add_argument('--support-out',type=Path,help='write generated/manual covered symbols as a generic support manifest')
    args=ap.parse_args(); prefixes=tuple(args.prefix or ['Landroid/','Ljava/','Ljavax/','Lorg/xmlpull/'])
    try:
        deps=load_json(args.deps_report); spec=load_json(args.codegen)
        methods={x for x in demand_imports(deps,prefixes) if '->' in x and '(' in x}
        manual=manual_literal_matches(methods,args.runtime_source)
        report=build_report(deps,spec,prefixes,manual)
        if args.support_out is not None:
            gm,gf=generated_keys(spec)
            supported=sorted((gm|gf|set(report['manualLiteralMatches'])) & demand_imports(deps,prefixes))
            args.support_out.parent.mkdir(parents=True,exist_ok=True)
            args.support_out.write_text('\n'.join(supported)+('\n' if supported else ''),encoding='utf-8')
    except (OSError,ValueError,json.JSONDecodeError) as e: ap.error(str(e))
    if args.json: print(json.dumps(report,indent=2,sort_keys=True)); return 0
    s=report['summary']; print(f"framework demands: {s['methods']} methods, {s['fields']} fields; generated coverage: {s['generatedMethods']} methods, {s['generatedFields']} fields; manual literal matches: {s['manualLiteralMethods']}")
    print(f"pending review: {s['pendingMethods']} methods, {s['pendingFields']} fields; recipe candidates: {len(report['recipeCandidates'])}")
    for owner in report['owners'][:30]: print(f"{owner['methods']+owner['fields']:4d}  {owner['class']}  methods={owner['methods']} fields={owner['fields']}")
    return 0
if __name__=='__main__': raise SystemExit(main())
