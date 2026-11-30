from pathlib import Path

def signals_for_security(graph: dict):
    terms=('key','secret','token','priv','lock','debug','data','state')
    return [r for r in graph.get('registers',[]) if any(t in r['name'].lower() for t in terms)]
