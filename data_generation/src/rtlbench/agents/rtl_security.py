from rtlbench.analysis.rtl_graph import analyze_files
from rtlbench.analysis.security_slice import signals_for_security

def run_a1(root, build, *, graph=None):
    if graph is None:
        graph=analyze_files(root,build['compile_files'],build['top_module'])
    signals=signals_for_security(graph)
    assets=[]
    for index, item in enumerate(signals,1):
        assets.append({'asset_id':f'asset_{index}','name':item['name'],'rtl_signals':[item['name']], 'evidence':[{'file':item['file'],'start_line':item['line'],'end_line':item['line']}], 'confidence':'inferred','reason':'Security-sensitive signal name requires semantic confirmation'})
    return graph, {'function':'Imported RTL profile; semantic confirmation pending','assets':assets,'trust_boundaries':[],'limitations':graph['limitations']}
